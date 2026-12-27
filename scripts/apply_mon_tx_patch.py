#!/usr/bin/env python3
"""
Monitor injection patcher (v3) for Xiaomi 12 (cupid, QCA6490 / qcacld-3.0).

Pinned baseline (sources.json):
  - qcacld-3.0        @ ac312f8b
  - qca-wifi-host-cmn @ 5ae9b522

Layers:
  1. wlan_hdd_main.c: radiotap TX validation, vdev_id guard, pData=buf,
                      carrier_on + tx_queues_started, AND safe teardown via
                      cupid_mon_helper_stop() in hdd_stop() BEFORE vdev free.
  2. wma_data.c:      workqueue-backed hidden WMI_VDEV_TYPE_AP helper vdev
                      with htt_cmn_pkt_type_raw + self-peer + vdev_start +
                      AUTH + 3-arg vdev_up, BOTH Pure DP (cdp_tx_send_exc) and
                      WMI (wmi_mgmt_unified_cmd_send) paths, runtime toggles
                      (mon_helper_enable, mon_direct_dp), and read-only
                      mon_stats sysfs counter.
  3. wma_mgmt.c:      tagged desc_id (0xE000|seq) completion interception,
                      DMA unmap + qdf_nbuf_free (zero leak).
  4. dp_tx.c:         allow non-DATA frames in dp_tx_prepare_raw() for raw
                      injection, and report completion count in
                      dp_tx_desc_release() for DP_TX_DESC_FLAG_TO_FW frames.
  5. dp_main.c:       dp_monitor_poll_tx_completions() in dp_interrupt_timer()
                      (monitor/poll TX completion drain).
"""
import pathlib
import sys

hdd_path = pathlib.Path(sys.argv[1]).resolve()
wma_data_path = hdd_path.parents[2] / "wma/src/wma_data.c"
wma_mgmt_path = hdd_path.parents[2] / "wma/src/wma_mgmt.c"
cmn_dp_dir = hdd_path.parents[4] / "qca-wifi-host-cmn/dp/wifi3.0"
dp_tx_path = cmn_dp_dir / "dp_tx.c"
dp_main_path = cmn_dp_dir / "dp_main.c"

for p in (hdd_path, wma_data_path, wma_mgmt_path, dp_tx_path, dp_main_path):
    if not p.exists():
        raise SystemExit(f"ERROR: missing expected file: {p}")

# ---------------------------------------------------------------------------
# 1. Patch wlan_hdd_main.c (TX ops + carrier_on + teardown in hdd_stop)
# ---------------------------------------------------------------------------
src = hdd_path.read_text()

if "hdd_mon_hard_start_xmit" not in src:
    ops_anchor = """static const struct net_device_ops wlan_mon_drv_ops = {
\t.ndo_open = hdd_mon_open,
\t.ndo_stop = hdd_stop,
\t.ndo_get_stats = hdd_get_stats,
};"""
    ops_replacement = """static netdev_tx_t __hdd_mon_hard_start_xmit(struct sk_buff *skb,
\t\t\t\t\t      struct net_device *net_dev)
{
\tstruct hdd_adapter *adapter = WLAN_HDD_GET_PRIV_PTR(net_dev);
\tuint8_t *buf = NULL;
\tvoid *pkt = NULL;
\tvoid *wma_ctx;
\tuint16_t frm_len;
\tuint16_t rtap_len = 0;
\tuint8_t *frame_ptr;
\tQDF_STATUS status;

\tif (!skb || !adapter) {
\t\tif (skb)
\t\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}
\tif (skb_linearize(skb)) {
\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}
\tif (skb->len < 24) {
\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}
\t/* Ignore non-radiotap kernel traffic on monitor interface */
\tif (skb->len < 8 || skb->data[0] != 0 || skb->data[1] != 0) {
\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}
\trtap_len = skb->data[2] | (skb->data[3] << 8);
\tif (rtap_len < 8 || rtap_len >= skb->len) {
\t\thdd_err_rl("%s: drop: bad rtap_len=%u skb->len=%u",
\t\t\t   __func__, rtap_len, skb->len);
\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}
\tif (adapter->vdev_id == 0xFF) {
\t\thdd_err_rl("%s: drop: invalid vdev_id=255", __func__);
\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}

\tframe_ptr = skb->data + rtap_len;
\tfrm_len = (uint16_t)(skb->len - rtap_len);
\tif (frm_len < 24 || frm_len > 2352) {
\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}

\twma_ctx = __cds_get_context(QDF_MODULE_ID_WMA, __func__);
\tif (!wma_ctx) {
\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}

\tstatus = cds_packet_alloc(frm_len, (void **)&buf, &pkt);
\tif (!QDF_IS_STATUS_SUCCESS(status) || !buf || !pkt) {
\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}

\tqdf_mem_copy(buf, frame_ptr, frm_len);
\tkfree_skb(skb);

\tstatus = wma_tx_packet(wma_ctx, pkt, frm_len,
\t\t\t       TXRX_FRM_802_11_MGMT, ANI_TXDIR_TODS,
\t\t\t       0, NULL, buf, NULL, NULL,
\t\t\t       0, adapter->vdev_id, false, 0,
\t\t\t       0, 0);
\thdd_err_rl("%s: mon_tx status=%d frm_len=%u rtap=%u vdev=%u mode=%d",
\t\t   __func__, status, frm_len, rtap_len,
\t\t   adapter->vdev_id, adapter->device_mode);

\treturn NETDEV_TX_OK;
}

static netdev_tx_t hdd_mon_hard_start_xmit(struct sk_buff *skb,
\t\t\t\t\t    struct net_device *net_dev)
{
\tnetdev_tx_t ret;
\tstruct osif_vdev_sync *vdev_sync;
\tint sync_ret;

\tsync_ret = osif_vdev_sync_trans_start(net_dev, &vdev_sync);
\tif (sync_ret) {
\t\thdd_err_rl("%s: drop: osif_vdev_sync_trans_start failed ret=%d len=%u",
\t\t\t   __func__, sync_ret, skb ? skb->len : 0);
\t\tif (skb)
\t\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}

\tret = __hdd_mon_hard_start_xmit(skb, net_dev);
\tosif_vdev_sync_trans_stop(vdev_sync);
\treturn ret;
}

static const struct net_device_ops wlan_mon_drv_ops = {
\t.ndo_open = hdd_mon_open,
\t.ndo_stop = hdd_stop,
\t.ndo_get_stats = hdd_get_stats,
\t.ndo_start_xmit = hdd_mon_hard_start_xmit,
};"""
    assert src.count(ops_anchor) == 1, "ops_anchor mismatch in wlan_hdd_main.c"
    src = src.replace(ops_anchor, ops_replacement, 1)
    print("OK: patched wlan_mon_drv_ops in wlan_hdd_main.c")
else:
    print("INFO: hdd_mon_hard_start_xmit already present in wlan_hdd_main.c")

if "mon_tx: carrier_on" not in src:
    old_open = """\t\thdd_err("hdd_wlan_start_modules() successful !");"""
    new_open = """\t\thdd_err("hdd_wlan_start_modules() successful !");
\t\tif (adapter->vdev_id != 0xFF) {
\t\t\tvoid *soc = cds_get_context(QDF_MODULE_ID_SOC);
\t\t\tcdp_config_param_type vdev_param = {0};
\t\t\tQDF_STATUS raw_status;
\t\t\tvdev_param.cdp_vdev_param_tx_encap = htt_cmn_pkt_type_raw;
\t\t\traw_status = soc ? cdp_txrx_set_vdev_param(soc, adapter->vdev_id,
\t\t\t\t\t\t\t\t   CDP_TX_ENCAP_TYPE,
\t\t\t\t\t\t\t\t   vdev_param)
\t\t\t\t\t : QDF_STATUS_E_INVAL;
\t\t\thdd_err("mon_tx: raw_encap set vdev=%u status=%d",
\t\t\t\tadapter->vdev_id, raw_status);
\t\t\t/* V2 flow-control pool is not pre-mapped for monitor vdev.
\t\t\t * Map it here (process context) so dp_tx_desc_alloc() works.
\t\t\t * Matches hdd_v2_flow_pool_map(); create_flow_pool() reattaches
\t\t\t * safely if the pool already exists.
\t\t\t */
\t\t\tif (soc) {
\t\t\t\tQDF_STATUS __map_st = cdp_flow_pool_map(soc,
\t\t\t\t\tOL_TXRX_PDEV_ID, adapter->vdev_id);
\t\t\t\thdd_err("mon_tx: flow_pool_map vdev=%u pdev=%u st=%d",
\t\t\t\t\tadapter->vdev_id, (unsigned)OL_TXRX_PDEV_ID,
\t\t\t\t\t__map_st);
\t\t\t}
\t\t\tnetif_carrier_on(dev);
\t\t\tnetif_tx_start_all_queues(dev);
\t\t\thdd_err("mon_tx: carrier_on + tx_queues_started (vdev=%u mode=%d)",
\t\t\t\tadapter->vdev_id, adapter->device_mode);
\t\t} else {
\t\t\thdd_err("mon_tx: skip carrier_on (vdev=255 mode=%d)",
\t\t\t\tadapter->device_mode);
\t\t}"""
    assert src.count(old_open) == 1, "old_open mismatch in wlan_hdd_main.c"
    src = src.replace(old_open, new_open, 1)
    print("OK: patched __hdd_mon_open in wlan_hdd_main.c")
elif "mon_tx: raw_encap" not in src:
    # Upgrade already-patched source tree: inject raw encap before carrier_on.
    carrier_anchor = """\t\tif (adapter->vdev_id != 0xFF) {
\t\t\tnetif_carrier_on(dev);
\t\t\tnetif_tx_start_all_queues(dev);
\t\t\thdd_err("mon_tx: carrier_on + tx_queues_started (vdev=%u mode=%d)",
\t\t\t\tadapter->vdev_id, adapter->device_mode);
\t\t} else {"""
    carrier_replace = """\t\tif (adapter->vdev_id != 0xFF) {
\t\t\tvoid *soc = cds_get_context(QDF_MODULE_ID_SOC);
\t\t\tcdp_config_param_type vdev_param = {0};
\t\t\tQDF_STATUS raw_status;
\t\t\tvdev_param.cdp_vdev_param_tx_encap = htt_cmn_pkt_type_raw;
\t\t\traw_status = soc ? cdp_txrx_set_vdev_param(soc, adapter->vdev_id,
\t\t\t\t\t\t\t\t   CDP_TX_ENCAP_TYPE,
\t\t\t\t\t\t\t\t   vdev_param)
\t\t\t\t\t : QDF_STATUS_E_INVAL;
\t\t\thdd_err("mon_tx: raw_encap set vdev=%u status=%d",
\t\t\t\tadapter->vdev_id, raw_status);
\t\t\t/* V2 flow-control pool is not pre-mapped for monitor vdev.
\t\t\t * Map it here (process context) so dp_tx_desc_alloc() works.
\t\t\t * Matches hdd_v2_flow_pool_map(); create_flow_pool() reattaches
\t\t\t * safely if the pool already exists.
\t\t\t */
\t\t\tif (soc) {
\t\t\t\tQDF_STATUS __map_st = cdp_flow_pool_map(soc,
\t\t\t\t\tOL_TXRX_PDEV_ID, adapter->vdev_id);
\t\t\t\thdd_err("mon_tx: flow_pool_map vdev=%u pdev=%u st=%d",
\t\t\t\t\tadapter->vdev_id, (unsigned)OL_TXRX_PDEV_ID,
\t\t\t\t\t__map_st);
\t\t\t}
\t\t\tnetif_carrier_on(dev);
\t\t\tnetif_tx_start_all_queues(dev);
\t\t\thdd_err("mon_tx: carrier_on + tx_queues_started (vdev=%u mode=%d)",
\t\t\t\tadapter->vdev_id, adapter->device_mode);
\t\t} else {"""
    if src.count(carrier_anchor) == 1:
        src = src.replace(carrier_anchor, carrier_replace, 1)
        print("OK: upgraded __hdd_mon_open with raw_encap in wlan_hdd_main.c")
    else:
        print("WARN: could not upgrade __hdd_mon_open raw_encap (anchor not found)")
else:
    # raw_encap exists but flow pool map may be missing (older patch).
    old_open = """			hdd_err("mon_tx: raw_encap set vdev=%u status=%d",
				adapter->vdev_id, raw_status);
			netif_carrier_on(dev);"""
    new_open = """			hdd_err("mon_tx: raw_encap set vdev=%u status=%d",
				adapter->vdev_id, raw_status);
			/* V2 flow-control pool is not pre-mapped for monitor vdev.
			 * Map it here (process context) so dp_tx_desc_alloc() works.
			 * Matches hdd_v2_flow_pool_map(); create_flow_pool() reattaches
			 * safely if the pool already exists.
			 */
			if (soc) {
				QDF_STATUS __map_st = cdp_flow_pool_map(soc,
					OL_TXRX_PDEV_ID, adapter->vdev_id);
				hdd_err("mon_tx: flow_pool_map vdev=%u pdev=%u st=%d",
					adapter->vdev_id, (unsigned)OL_TXRX_PDEV_ID,
					__map_st);
			}
			netif_carrier_on(dev);"""
    if old_open in src and "flow_pool_map vdev=%u" not in src:
        src = src.replace(old_open, new_open, 1)
        print("OK: upgraded __hdd_mon_open with monitor flow_pool_map in wlan_hdd_main.c")

if "cupid_mon_helper_stop();" not in src:
    stop_anchor = "\terrno = hdd_stop_no_trans(net_dev);"
    stop_replace = (
        "\t{\n"
        "\t\tstruct hdd_adapter *__mon_adp = WLAN_HDD_GET_PRIV_PTR(net_dev);\n"
        "\t\tif (__mon_adp && __mon_adp->device_mode == QDF_MONITOR_MODE)\n"
        "\t\t\tcupid_mon_helper_stop();\n"
        "\t}\n\n"
        + stop_anchor
    )
    hdd_stop_sig = "static int hdd_stop(struct net_device *net_dev)"
    assert src.count(hdd_stop_sig) == 1, "hdd_stop_sig mismatch in wlan_hdd_main.c"
    src = src.replace(hdd_stop_sig, "extern void cupid_mon_helper_stop(void);\n\n" + hdd_stop_sig, 1)
    assert src.count(stop_anchor) == 1, "stop_anchor mismatch in wlan_hdd_main.c"
    src = src.replace(stop_anchor, stop_replace, 1)
    print("OK: patched hdd_stop teardown hook in wlan_hdd_main.c")

hdd_path.write_text(src)

# ---------------------------------------------------------------------------
# 2. Patch wma_data.c (full lifecycle + Pure DP + WMI + mon_stats)
# ---------------------------------------------------------------------------
wma_src = wma_data_path.read_text()

if "cupid_mon_helper_stop" not in wma_src:
    inc_anchor = '#include "qdf_util.h"'
    inc_insert = (
        inc_anchor + '\n'
        '#include <linux/moduleparam.h>\n'
        '#include <linux/mutex.h>\n'
        '#include <linux/workqueue.h>\n'
        '#include <linux/delay.h>\n'
        '#include "wlan_reg_services_api.h"\n'
        '#include "wlan_vdev_mlme_api.h"\n'
        '#include "cdp_txrx_cmn.h"\n'
        '#include "cdp_txrx_peer_ops.h"\n'
    )
    assert wma_src.count(inc_anchor) == 1, "inc_anchor mismatch in wma_data.c"
    wma_src = wma_src.replace(inc_anchor, inc_insert, 1)

    helper_code = r"""
/* -------------------------------------------------------------------------
 * Monitor injection helper v3 (cupid / QCA6490)
 * - Hidden WMI_VDEV_TYPE_AP helper vdev with htt_cmn_pkt_type_raw & peer
 * - Pure DP (cdp_tx_send_exc) default + WMI fallback (mon_direct_dp=0)
 * - Full teardown on hdd_stop() / mode switch via cupid_mon_helper_stop()
 * - Read-only /sys/module/qca6490/parameters/mon_stats diagnostics
 * ------------------------------------------------------------------------- */
#define CUPID_MON_DESC_TAG       0xE000U
#define CUPID_MON_DESC_TAG_MASK  0xF000U
#define CUPID_MON_DESC_SEQ_MASK  0x0FFFU
#define CUPID_MON_SLOT_COUNT     32U

static bool mon_helper_enable = false;
module_param(mon_helper_enable, bool, 0644);
MODULE_PARM_DESC(mon_helper_enable,
		 "Route peerless monitor TX via hidden helper vdev (1=on default, 0=direct).");

static uint mon_helper_vdev_type = 2; /* 3=AP (OP9P default), 2=STA (Loukious) */
module_param(mon_helper_vdev_type, uint, 0644);
MODULE_PARM_DESC(mon_helper_vdev_type,
		 "Hidden helper vdev type when mon_helper_enable=1: 3=AP(default, OP9P), 2=STA.");

static bool mon_direct_dp = false;
module_param(mon_direct_dp, bool, 0644);
MODULE_PARM_DESC(mon_direct_dp,
		 "When helper enabled: 1=Pure DP, 0=WMI mgmt. "
		 "When helper disabled: 0=mgmt descriptor/WMI path (default), 1=DP-direct.");

struct cupid_mon_slot {
	qdf_nbuf_t nbuf;
	uint16_t desc_id;
};

struct cupid_mon_helper_ctx {
	bool initialized;
	bool stopping;
	spinlock_t lock;
	struct mutex helper_lock;
	qdf_nbuf_queue_t pending;
	struct work_struct work;
	tp_wma_handle wma;
	uint8_t mon_vdev_id;
	uint32_t pending_freq;

	bool created;
	bool wmi_created;
	bool dp_attached;
	bool dp_peer_attached;
	bool fw_peer_created;
	bool wmi_started;
	bool wmi_up;
	uint8_t vdev_id;
	uint8_t owner_mon_vdev_id;
	uint32_t chanfreq;
	uint8_t mac_addr[QDF_MAC_ADDR_SIZE];

	uint16_t seq;
	struct cupid_mon_slot slots[CUPID_MON_SLOT_COUNT];
	atomic64_t dp_submitted;
	atomic64_t dp_failed;
	atomic64_t dp_released;
	atomic64_t wmi_submitted;
	atomic64_t wmi_ok;
	atomic64_t wmi_err;
};

static struct cupid_mon_helper_ctx g_cupid_mon;

static int cupid_mon_stats_get(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE,
		"ready=%u helper_vdev=%u mon_vdev=%u freq=%u stopping=%u "
		"dp_sub=%lld dp_fail=%lld dp_rel=%lld "
		"wmi_sub=%lld wmi_ok=%lld wmi_err=%lld\n",
		READ_ONCE(g_cupid_mon.created),
		READ_ONCE(g_cupid_mon.vdev_id),
		READ_ONCE(g_cupid_mon.owner_mon_vdev_id),
		READ_ONCE(g_cupid_mon.chanfreq),
		READ_ONCE(g_cupid_mon.stopping),
		atomic64_read(&g_cupid_mon.dp_submitted),
		atomic64_read(&g_cupid_mon.dp_failed),
		atomic64_read(&g_cupid_mon.dp_released),
		atomic64_read(&g_cupid_mon.wmi_submitted),
		atomic64_read(&g_cupid_mon.wmi_ok),
		atomic64_read(&g_cupid_mon.wmi_err));
}

static const struct kernel_param_ops cupid_mon_stats_ops = {
	.get = cupid_mon_stats_get,
};
module_param_cb(mon_stats, &cupid_mon_stats_ops, NULL, 0444);

void cupid_mon_dp_release_notify(uint8_t comp_status);
void cupid_mon_dp_release_notify(uint8_t comp_status)
{
	(void)comp_status;
	atomic64_inc(&g_cupid_mon.dp_released);
}

static void cupid_mon_helper_destroy(tp_wma_handle wma)
{
	ol_txrx_soc_handle soc = cds_get_context(QDF_MODULE_ID_SOC);

	if (!wma || !wma->wmi_handle) {
		g_cupid_mon.created = false;
		g_cupid_mon.wmi_created = false;
		g_cupid_mon.dp_attached = false;
		g_cupid_mon.dp_peer_attached = false;
		g_cupid_mon.fw_peer_created = false;
		g_cupid_mon.wmi_started = false;
		g_cupid_mon.wmi_up = false;
		g_cupid_mon.chanfreq = 0;
		return;
	}

	if (g_cupid_mon.wmi_up) {
		wmi_unified_vdev_down_send(wma->wmi_handle,
					   g_cupid_mon.vdev_id);
		g_cupid_mon.wmi_up = false;
	}
	if (g_cupid_mon.wmi_started) {
		wmi_unified_vdev_stop_send(wma->wmi_handle,
					   g_cupid_mon.vdev_id);
		g_cupid_mon.wmi_started = false;
		msleep(30);
	}
	if (g_cupid_mon.fw_peer_created) {
		wmi_unified_peer_delete_send(wma->wmi_handle,
					     g_cupid_mon.mac_addr,
					     g_cupid_mon.vdev_id);
		g_cupid_mon.fw_peer_created = false;
		msleep(20);
	}
	if (g_cupid_mon.dp_peer_attached && soc) {
		cdp_peer_delete(soc, g_cupid_mon.vdev_id,
				g_cupid_mon.mac_addr, 0);
		g_cupid_mon.dp_peer_attached = false;
	}
	if (g_cupid_mon.dp_attached && soc) {
		cdp_vdev_detach(soc, g_cupid_mon.vdev_id, NULL, NULL);
		g_cupid_mon.dp_attached = false;
	}
	if (g_cupid_mon.wmi_created) {
		wmi_unified_vdev_delete_send(wma->wmi_handle,
					     g_cupid_mon.vdev_id);
		g_cupid_mon.wmi_created = false;
		msleep(30);
	}
	if (g_cupid_mon.created)
		wma_err("mon_helper: destroyed helper vdev=%u (mon=%u)",
			g_cupid_mon.vdev_id, g_cupid_mon.owner_mon_vdev_id);
	g_cupid_mon.created = false;
	g_cupid_mon.chanfreq = 0;
}

void cupid_mon_helper_stop(void);
void cupid_mon_helper_stop(void)
{
	unsigned long flags;
	qdf_nbuf_t nbuf;
	tp_wma_handle wma;

	if (!READ_ONCE(g_cupid_mon.initialized))
		return;

	spin_lock_irqsave(&g_cupid_mon.lock, flags);
	WRITE_ONCE(g_cupid_mon.stopping, true);
	while ((nbuf = qdf_nbuf_queue_remove(&g_cupid_mon.pending)) != NULL)
		qdf_nbuf_free(nbuf);
	wma = g_cupid_mon.wma;
	spin_unlock_irqrestore(&g_cupid_mon.lock, flags);

	cancel_work_sync(&g_cupid_mon.work);

	mutex_lock(&g_cupid_mon.helper_lock);
	cupid_mon_helper_destroy(wma);
	mutex_unlock(&g_cupid_mon.helper_lock);

	spin_lock_irqsave(&g_cupid_mon.lock, flags);
	WRITE_ONCE(g_cupid_mon.stopping, false);
	spin_unlock_irqrestore(&g_cupid_mon.lock, flags);
	wma_err("mon_helper: STOP cleanup complete");
}

static QDF_STATUS cupid_mon_helper_ensure(tp_wma_handle wma,
					  uint8_t mon_vdev_id,
					  uint32_t chanfreq)
{
	struct vdev_create_params create = {0};
	struct vdev_start_params start = {0};
	struct vdev_up_params up = {0};
	struct vdev_set_params encap = {0};
	struct peer_create_params peer = {0};
	struct cdp_vdev_info vdev_info = {0};
	struct wlan_objmgr_vdev *mon_vdev;
	struct vdev_mlme_obj *mon_mlme;
	struct wlan_channel *mon_chan;
	ol_txrx_soc_handle soc = cds_get_context(QDF_MODULE_ID_SOC);
	uint8_t *mon_mac;
	uint32_t dfs_region = 0;
	int i, max_id;
	QDF_STATUS status;

	if (!wma || !wma->wmi_handle || !wma->pdev || !soc)
		return QDF_STATUS_E_INVAL;
	if (mon_vdev_id >= wma->max_bssid || !chanfreq)
		return QDF_STATUS_E_INVAL;

	if (g_cupid_mon.created &&
	    g_cupid_mon.wma == wma &&
	    g_cupid_mon.owner_mon_vdev_id == mon_vdev_id &&
	    g_cupid_mon.chanfreq == chanfreq &&
	    wma->interfaces[mon_vdev_id].vdev)
		return QDF_STATUS_SUCCESS;

	if (g_cupid_mon.created)
		cupid_mon_helper_destroy(wma);

	mon_vdev = wma->interfaces[mon_vdev_id].vdev;
	if (!mon_vdev)
		return QDF_STATUS_E_INVAL;

	mon_mlme = wlan_vdev_mlme_get_cmpt_obj(mon_vdev);
	mon_chan = wlan_vdev_get_active_channel(mon_vdev);
	mon_mac = wlan_vdev_mlme_get_macaddr(mon_vdev);
	if (!mon_mlme || !mon_chan || !mon_mac)
		return QDF_STATUS_E_INVAL;

	max_id = wma->max_bssid;
	g_cupid_mon.vdev_id = 0xFF;
	for (i = max_id - 1; i >= 0; i--) {
		if (i == mon_vdev_id)
			continue;
		if (!wma->interfaces[i].vdev) {
			g_cupid_mon.vdev_id = (uint8_t)i;
			break;
		}
	}
	if (g_cupid_mon.vdev_id == 0xFF)
		return QDF_STATUS_E_RESOURCES;

	qdf_mem_copy(g_cupid_mon.mac_addr, mon_mac, QDF_MAC_ADDR_SIZE);
	g_cupid_mon.mac_addr[0] = (g_cupid_mon.mac_addr[0] ^ 0x04) | 0x02;
	g_cupid_mon.mac_addr[0] &= ~0x01;
	g_cupid_mon.owner_mon_vdev_id = mon_vdev_id;

	create.vdev_id = g_cupid_mon.vdev_id;
	create.type = (mon_helper_vdev_type == 3) ? WMI_VDEV_TYPE_AP : WMI_VDEV_TYPE_STA;
	create.nss_2g = 1;
	create.nss_5g = 1;
	wma_err("mon_helper: creating helper type=%u vdev=%u mon=%u freq=%u",
		create.type, g_cupid_mon.vdev_id, mon_vdev_id, chanfreq);
	status = wmi_unified_vdev_create_send(wma->wmi_handle,
					      g_cupid_mon.mac_addr, &create);
	if (QDF_IS_STATUS_ERROR(status))
		goto fail;
	g_cupid_mon.wmi_created = true;
	msleep(40);

	vdev_info.vdev_mac_addr = g_cupid_mon.mac_addr;
	vdev_info.vdev_id = g_cupid_mon.vdev_id;
	vdev_info.op_mode = (mon_helper_vdev_type == 3) ? wlan_op_mode_ap : wlan_op_mode_sta;
	vdev_info.subtype = wlan_op_subtype_none;
	status = cdp_vdev_attach(soc, wlan_objmgr_pdev_get_pdev_id(wma->pdev),
				 &vdev_info);
	if (QDF_IS_STATUS_ERROR(status))
		goto fail;
	g_cupid_mon.dp_attached = true;

	encap.vdev_id = g_cupid_mon.vdev_id;
	encap.param_id = wmi_vdev_param_tx_encap_type;
	encap.param_value = htt_cmn_pkt_type_raw;
	(void)wmi_unified_vdev_set_param_send(wma->wmi_handle, &encap);

	status = cdp_peer_create(soc, g_cupid_mon.vdev_id,
				 g_cupid_mon.mac_addr);
	if (QDF_IS_STATUS_ERROR(status))
		goto fail;
	g_cupid_mon.dp_peer_attached = true;

	peer.peer_addr = g_cupid_mon.mac_addr;
	peer.peer_type = WMI_PEER_TYPE_DEFAULT;
	peer.vdev_id = g_cupid_mon.vdev_id;
	status = wmi_unified_peer_create_send(wma->wmi_handle, &peer);
	if (QDF_IS_STATUS_ERROR(status))
		goto fail;
	g_cupid_mon.fw_peer_created = true;
	msleep(30);

	(void)cdp_peer_setup(soc, g_cupid_mon.vdev_id,
			     g_cupid_mon.mac_addr, NULL);

	start.vdev_id = g_cupid_mon.vdev_id;
	start.channel.chan_id = mon_chan->ch_ieee;
	start.channel.pwr = mon_mlme->mgmt.generic.tx_power;
	start.channel.mhz = chanfreq;
	start.channel.half_rate = mon_mlme->mgmt.rate_info.half_rate;
	start.channel.quarter_rate = mon_mlme->mgmt.rate_info.quarter_rate;
	start.channel.dfs_set = wlan_reg_is_dfs_for_freq(wma->pdev, chanfreq);
	start.channel.is_chan_passive = start.channel.dfs_set;
	start.channel.allow_ht = mon_mlme->proto.ht_info.allow_ht;
	start.channel.allow_vht = mon_mlme->proto.vht_info.allow_vht;
	start.channel.phy_mode = mon_mlme->mgmt.generic.phy_mode;
	start.channel.cfreq1 = mon_chan->ch_cfreq1 ?: chanfreq;
	start.channel.cfreq2 = mon_chan->ch_cfreq2;
	start.channel.maxpower = mon_mlme->mgmt.generic.maxpower;
	start.channel.minpower = mon_mlme->mgmt.generic.minpower;
	start.channel.maxregpower = mon_mlme->mgmt.generic.maxregpower;
	start.channel.antennamax = mon_mlme->mgmt.generic.antennamax;
	start.channel.reg_class_id = mon_mlme->mgmt.generic.reg_class_id;
	start.preferred_tx_streams = 1;
	start.preferred_rx_streams = 1;
	wlan_reg_get_dfs_region(wma->pdev, &dfs_region);
	start.regdomain = dfs_region;
	start.he_ops = mon_mlme->proto.he_ops_info.he_ops;
	status = wmi_unified_vdev_start_send(wma->wmi_handle, &start);
	if (QDF_IS_STATUS_ERROR(status))
		goto fail;
	g_cupid_mon.wmi_started = true;
	msleep(40);

	(void)cdp_peer_state_update(soc, g_cupid_mon.mac_addr,
				    OL_TXRX_PEER_STATE_AUTH);
	(void)wma_set_peer_param(wma, g_cupid_mon.mac_addr,
				 WMI_HOST_PEER_AUTHORIZE, 1,
				 g_cupid_mon.vdev_id);

	up.vdev_id = g_cupid_mon.vdev_id;
	status = wmi_unified_vdev_up_send(wma->wmi_handle,
					  g_cupid_mon.mac_addr, &up);
	if (QDF_IS_STATUS_ERROR(status))
		goto fail;
	g_cupid_mon.wmi_up = true;
	g_cupid_mon.chanfreq = chanfreq;
	g_cupid_mon.created = true;
	wma_err("mon_helper: READY helper_vdev=%u mon_vdev=%u freq=%u mac="
		QDF_MAC_ADDR_FMT,
		g_cupid_mon.vdev_id, mon_vdev_id, chanfreq,
		QDF_MAC_ADDR_REF(g_cupid_mon.mac_addr));
	return QDF_STATUS_SUCCESS;

fail:
	wma_err("mon_helper: ENSURE_FAIL status=%d vdev=%u freq=%u",
		status, g_cupid_mon.vdev_id, chanfreq);
	cupid_mon_helper_destroy(wma);
	return status;
}

bool cupid_mon_helper_complete(tp_wma_handle wma_handle, uint32_t desc_id,
			       uint32_t status);

bool cupid_mon_helper_complete(tp_wma_handle wma_handle, uint32_t desc_id,
			       uint32_t status)
{
	struct cupid_mon_slot *slot;
	qdf_nbuf_t nbuf = NULL;
	unsigned long flags;
	bool matched = false;

	(void)wma_handle;
	if ((desc_id & CUPID_MON_DESC_TAG_MASK) != CUPID_MON_DESC_TAG)
		return false;

	if (!READ_ONCE(g_cupid_mon.initialized))
		return true;

	slot = &g_cupid_mon.slots[desc_id % CUPID_MON_SLOT_COUNT];
	spin_lock_irqsave(&g_cupid_mon.lock, flags);
	if (slot->nbuf && slot->desc_id == (uint16_t)desc_id) {
		nbuf = slot->nbuf;
		slot->nbuf = NULL;
		slot->desc_id = 0;
		matched = true;
	}
	spin_unlock_irqrestore(&g_cupid_mon.lock, flags);

	if (nbuf) {
		qdf_nbuf_unmap_single(cds_get_context(QDF_MODULE_ID_QDF_DEVICE),
				      nbuf, QDF_DMA_TO_DEVICE);
		qdf_nbuf_free(nbuf);
	}

	if (status == 0)
		atomic64_inc(&g_cupid_mon.wmi_ok);
	else
		atomic64_inc(&g_cupid_mon.wmi_err);

	wma_err_rl("mon_helper: TX_COMP desc=0x%x status=%u matched=%d ok=%lld err=%lld",
		   desc_id, status, matched,
		   atomic64_read(&g_cupid_mon.wmi_ok),
		   atomic64_read(&g_cupid_mon.wmi_err));
	return true;
}

static void cupid_mon_helper_work(struct work_struct *work)
{
	tp_wma_handle wma;
	qdf_nbuf_t nbuf;
	unsigned long flags;
	uint8_t mon_vdev_id;
	uint32_t chanfreq;
	QDF_STATUS status;

	mutex_lock(&g_cupid_mon.helper_lock);
	for (;;) {
		struct wmi_mgmt_params params = {0};
		struct cupid_mon_slot *slot;
		uint16_t desc_id;

		spin_lock_irqsave(&g_cupid_mon.lock, flags);
		if (READ_ONCE(g_cupid_mon.stopping)) {
			spin_unlock_irqrestore(&g_cupid_mon.lock, flags);
			break;
		}
		nbuf = qdf_nbuf_queue_remove(&g_cupid_mon.pending);
		wma = g_cupid_mon.wma;
		mon_vdev_id = g_cupid_mon.mon_vdev_id;
		chanfreq = g_cupid_mon.pending_freq;
		spin_unlock_irqrestore(&g_cupid_mon.lock, flags);

		if (!nbuf)
			break;

		if (!wma || !wma->wmi_handle) {
			qdf_nbuf_free(nbuf);
			continue;
		}

		if (!chanfreq && mon_vdev_id < wma->max_bssid)
			chanfreq = wma->interfaces[mon_vdev_id].ch_freq;
		if (!chanfreq) {
			wma_err_rl("mon_helper: no chanfreq for mon_vdev=%u, dropping frame", mon_vdev_id);
			qdf_nbuf_free(nbuf);
			continue;
		}
		status = cupid_mon_helper_ensure(wma, mon_vdev_id, chanfreq);
		if (QDF_IS_STATUS_ERROR(status)) {
			wma_err_rl("mon_helper: ensure failed st=%d mon_vdev=%u freq=%u", status, mon_vdev_id, chanfreq);
			qdf_nbuf_free(nbuf);
			continue;
		}

		spin_lock_irqsave(&g_cupid_mon.lock, flags);
		desc_id = CUPID_MON_DESC_TAG |
			  ((++g_cupid_mon.seq) & CUPID_MON_DESC_SEQ_MASK);
		slot = &g_cupid_mon.slots[desc_id % CUPID_MON_SLOT_COUNT];
		spin_unlock_irqrestore(&g_cupid_mon.lock, flags);

		if (mon_direct_dp) {
			ol_txrx_soc_handle soc = cds_get_context(QDF_MODULE_ID_SOC);
			struct cdp_tx_exception_metadata tx_exc = {0};
			qdf_nbuf_t unsent;
			uint16_t frm_len = (uint16_t)qdf_nbuf_len(nbuf);

			qdf_nbuf_set_next(nbuf, NULL);
			tx_exc.peer_id = CDP_INVALID_PEER;
			/*
			 * Use best-effort TID 0. HTT_TX_EXT_TID_INVALID(31) is
			 * interpreted as "do not override TID", but the datapath
			 * indexes pdev->stats.tid_stats.tid_tx_stats[ring_id][tid]
			 * with CDP_MAX_DATA_TIDS=9 -> OOB/UBSAN panic on TX.
			 */
			tx_exc.tid = 0;
			tx_exc.tx_encap_type = htt_cmn_pkt_type_raw;
			tx_exc.sec_type = CDP_INVALID_SEC_TYPE;
			tx_exc.is_tx_sniffer = 1;
			tx_exc.ppdu_cookie = desc_id;
			/* Default num_msdu_exception_desc may be 0. */
			{
				static int mon_exc_limit_done;
				if (!mon_exc_limit_done && soc) {
					cdp_soc_set_param(soc,
						DP_SOC_PARAM_MSDU_EXCEPTION_DESC, 4096);
					mon_exc_limit_done = 1;
					wma_err_rl("mon_helper: bumped MSDU_EXCEPTION_DESC=4096");
				}
			}
			/* V2 flow-control pool is not pre-mapped for monitor vdev.
			 * Workqueue context: safe to call (may alloc). Reattach is ok.
			 */
			{
				static uint8_t mon_pool_vdev = 0xFF;
				if (soc && mon_pool_vdev != g_cupid_mon.vdev_id) {
					QDF_STATUS __map_st = cdp_flow_pool_map(
						soc, 0, g_cupid_mon.vdev_id);
					wma_err_rl("mon_helper: flow_pool_map vdev=%u st=%d",
						   g_cupid_mon.vdev_id, __map_st);
					mon_pool_vdev = g_cupid_mon.vdev_id;
				}
			}

			unsent = soc ? cdp_tx_send_exc(soc, g_cupid_mon.vdev_id,
						       nbuf, &tx_exc) : nbuf;
			if (unsent) {
				atomic64_inc(&g_cupid_mon.dp_failed);
				wma_err_rl("mon_helper: DP_FAIL vdev=%u freq=%u len=%u",
					   g_cupid_mon.vdev_id, chanfreq, frm_len);
				qdf_nbuf_free(unsent);
			} else {
				atomic64_inc(&g_cupid_mon.dp_submitted);
				wma_err_rl("mon_helper: DP_SUB desc=0x%x vdev=%u freq=%u len=%u sub=%lld",
					   desc_id, g_cupid_mon.vdev_id, chanfreq,
					   frm_len,
					   atomic64_read(&g_cupid_mon.dp_submitted));
			}
			continue;
		}

		/* OTA path: send mgmt frame via hidden helper STA vdev.
		 * Use WMA 4-arg wma_mgmt_unified_cmd_send() (handles WMI-vs-DP
		 * mgmt service path). Pass tagged desc_id so the completion hook
		 * in wma_mgmt.c can free the nbuf/slot.
		 */
		{
			struct wlan_objmgr_vdev *helper_vdev =
				wma->interfaces[g_cupid_mon.vdev_id].vdev;
			struct wmi_mgmt_params wmi_p = {0};
			struct cupid_mon_slot *slot;
			unsigned long flags2;
			uint16_t desc_id2;
			uint16_t frm_len = (uint16_t)qdf_nbuf_len(nbuf);

			if (!helper_vdev) {
				wma_err_rl("mon_helper: no helper vdev obj, dropping frame");
				qdf_nbuf_free(nbuf);
				continue;
			}

			spin_lock_irqsave(&g_cupid_mon.lock, flags2);
			desc_id2 = CUPID_MON_DESC_TAG |
				   ((++g_cupid_mon.seq) & CUPID_MON_DESC_SEQ_MASK);
			slot = &g_cupid_mon.slots[desc_id2 % CUPID_MON_SLOT_COUNT];
			if (slot->nbuf) {
				qdf_nbuf_free(slot->nbuf);
				slot->nbuf = NULL;
			}
			slot->nbuf = nbuf;
			slot->desc_id = desc_id2;
			spin_unlock_irqrestore(&g_cupid_mon.lock, flags2);

			wmi_p.tx_frame = nbuf;
			wmi_p.frm_len = frm_len;
			wmi_p.vdev_id = g_cupid_mon.vdev_id;
			wmi_p.chanfreq = (uint16_t)chanfreq;
			wmi_p.desc_id = desc_id2;
			wmi_p.pdata = qdf_nbuf_data(nbuf);
			wmi_p.qdf_ctx = cds_get_context(QDF_MODULE_ID_QDF_DEVICE);
			wmi_p.tx_type = GENERIC_NODOWLOAD_ACK_COMP_INDEX;

			if (!wmi_p.qdf_ctx) {
				status = QDF_STATUS_E_INVAL;
			} else {
				status = wma_mgmt_unified_cmd_send(helper_vdev,
								   nbuf, desc_id2,
								   &wmi_p);
			}
			if (QDF_IS_STATUS_ERROR(status)) {
				spin_lock_irqsave(&g_cupid_mon.lock, flags2);
				if (slot->nbuf == nbuf && slot->desc_id == desc_id2) {
					slot->nbuf = NULL;
					slot->desc_id = 0;
				}
				spin_unlock_irqrestore(&g_cupid_mon.lock, flags2);
				wma_err_rl("mon_helper: TX_FAIL st=%d desc=0x%x vdev=%u freq=%u len=%u",
					   status, desc_id2, g_cupid_mon.vdev_id, chanfreq, frm_len);
				qdf_nbuf_free(nbuf);
			} else {
				atomic64_inc(&g_cupid_mon.wmi_submitted);
				wma_err_rl("mon_helper: TX_SUB desc=0x%x vdev=%u freq=%u len=%u sub=%lld",
					   desc_id2, g_cupid_mon.vdev_id, chanfreq, frm_len,
					   atomic64_read(&g_cupid_mon.wmi_submitted));
			}
			continue;
		}
	}
	mutex_unlock(&g_cupid_mon.helper_lock);
}

static QDF_STATUS cupid_mon_helper_enqueue(tp_wma_handle wma,
					   uint8_t mon_vdev_id,
					   uint32_t chanfreq,
					   qdf_nbuf_t nbuf)
{
	unsigned long flags;
	/* NOTE: no mon_helper_enable gate here; default monitor TX path uses
	 * this helper when monitor vdev has no bss peer. */

	if (!READ_ONCE(g_cupid_mon.initialized)) {
		spin_lock_init(&g_cupid_mon.lock);
		mutex_init(&g_cupid_mon.helper_lock);
		qdf_nbuf_queue_init(&g_cupid_mon.pending);
		INIT_WORK(&g_cupid_mon.work, cupid_mon_helper_work);
		WRITE_ONCE(g_cupid_mon.initialized, true);
	}

	spin_lock_irqsave(&g_cupid_mon.lock, flags);
	if (READ_ONCE(g_cupid_mon.stopping) ||
	    qdf_nbuf_queue_len(&g_cupid_mon.pending) >= 64) {
		spin_unlock_irqrestore(&g_cupid_mon.lock, flags);
		/* Caller (wma_tx_packet) frees on error status. */
		return QDF_STATUS_E_BUSY;
	}
	g_cupid_mon.wma = wma;
	g_cupid_mon.mon_vdev_id = mon_vdev_id;
	g_cupid_mon.pending_freq = chanfreq;
	qdf_nbuf_queue_add(&g_cupid_mon.pending, nbuf);
	spin_unlock_irqrestore(&g_cupid_mon.lock, flags);

	schedule_work(&g_cupid_mon.work);
	return QDF_STATUS_SUCCESS;
}

/* WMI-layer mgmt tx (2-arg) is declared by wmi_unified_api.h; keep a
 * fallback prototype only if needed by the include graph. */
"""
    proto_anchor = "QDF_STATUS wma_tx_packet("
    assert wma_src.count(proto_anchor) == 1, "proto_anchor mismatch in wma_data.c"
    wma_src = wma_src.replace(proto_anchor, helper_code + "\n" + proto_anchor, 1)

    tx_anchor = (
        "\tstatus = wlan_mgmt_txrx_mgmt_frame_tx(peer, wma_handle->mac_context,\n"
        "\t\t\t\t\t      (qdf_nbuf_t)tx_frame, NULL,\n"
        "\t\t\t\t\t      tx_frm_ota_comp_cb,\n"
        "\t\t\t\t\t      WLAN_UMAC_COMP_MLME,\n"
        "\t\t\t\t\t      &mgmt_param);\n\n"
        "\twlan_objmgr_peer_release_ref(peer, WLAN_MGMT_NB_ID);"
    )
    tx_replace = (
        "\tif (!peer && iface && iface->vdev && mon_helper_enable) {\n"
        "\t\t/* Force helper path (debug/override). */\n"
        "\t\tif (!mgmt_param.chanfreq && iface->ch_freq)\n"
        "\t\t\tmgmt_param.chanfreq = iface->ch_freq;\n"
        "\t\tstatus = cupid_mon_helper_enqueue(wma_handle, vdev_id,\n"
        "\t\t\t\t\t\t\t  mgmt_param.chanfreq,\n"
        "\t\t\t\t\t\t\t  (qdf_nbuf_t)tx_frame);\n"
        "\t\tif (QDF_IS_STATUS_SUCCESS(status)) {\n"
        "\t\t\twma_handle->tx_frm_download_comp_cb = NULL;\n"
        "\t\t\twma_handle->umac_data_ota_ack_cb = NULL;\n"
        "\t\t\tdownld_comp_required = false;\n"
        "\t\t}\n"
        "\t} else if (!peer && iface && iface->vdev && mon_direct_dp) {\n"
        "\t\t/* Debug-only DP-direct TX on monitor vdev. Not default. */\n"
        "\t\tol_txrx_soc_handle soc = cds_get_context(QDF_MODULE_ID_SOC);\n"
        "\t\tstruct cdp_tx_exception_metadata tx_exc = {0};\n"
        "\t\tqdf_nbuf_t unsent;\n"
        "\n"
        "\t\tif (!mgmt_param.chanfreq && iface->ch_freq)\n"
        "\t\t\tmgmt_param.chanfreq = iface->ch_freq;\n"
        "\t\tqdf_nbuf_set_next((qdf_nbuf_t)tx_frame, NULL);\n"
        "\t\ttx_exc.peer_id = CDP_INVALID_PEER;\n"
        "\t\ttx_exc.tid = 0; /* best-effort; invalid TID OOBs tid_stats */\n"
        "\t\ttx_exc.tx_encap_type = htt_cmn_pkt_type_raw;\n"
        "\t\ttx_exc.sec_type = CDP_INVALID_SEC_TYPE;\n"
        "\t\t{\n"
        "\t\t\tstatic int mon_exc_limit_done;\n"
        "\t\t\tif (!mon_exc_limit_done && soc) {\n"
        "\t\t\t\tcdp_soc_set_param(soc,\n"
        "\t\t\t\t\tDP_SOC_PARAM_MSDU_EXCEPTION_DESC, 4096);\n"
        "\t\t\t\tmon_exc_limit_done = 1;\n"
        "\t\t\t\twma_err_rl(\"mon_tx: bumped MSDU_EXCEPTION_DESC=4096\");\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t\tunsent = soc ? cdp_tx_send_exc(soc, vdev_id,\n"
        "\t\t\t\t\t       (qdf_nbuf_t)tx_frame,\n"
        "\t\t\t\t\t       &tx_exc)\n"
        "\t\t\t     : (qdf_nbuf_t)tx_frame;\n"
        "\t\tif (unsent) {\n"
        "\t\t\tatomic64_inc(&g_cupid_mon.dp_failed);\n"
        "\t\t\twma_err_rl(\"mon_tx: DP_DIRECT_FAIL vdev=%u freq=%u len=%u fail=%lld\",\n"
        "\t\t\t\t   vdev_id, mgmt_param.chanfreq, frmLen,\n"
        "\t\t\t\t   atomic64_read(&g_cupid_mon.dp_failed));\n"
        "\t\t\tstatus = QDF_STATUS_E_FAILURE;\n"
        "\t\t} else {\n"
        "\t\t\tatomic64_inc(&g_cupid_mon.dp_submitted);\n"
        "\t\t\twma_err_rl(\"mon_tx: DP_DIRECT_SUB vdev=%u freq=%u len=%u sub=%lld\",\n"
        "\t\t\t\t   vdev_id, mgmt_param.chanfreq, frmLen,\n"
        "\t\t\t\t   atomic64_read(&g_cupid_mon.dp_submitted));\n"
        "\t\t\twma_handle->tx_frm_download_comp_cb = NULL;\n"
        "\t\t\twma_handle->umac_data_ota_ack_cb = NULL;\n"
        "\t\t\tdownld_comp_required = false;\n"
        "\t\t\tstatus = QDF_STATUS_SUCCESS;\n"
        "\t\t}\n"
        "\t} else {\n"
        "\t\t/* Default path.\n"
        "\t\t * NEVER pass NULL peer to wlan_mgmt_txrx_mgmt_frame_tx(): it\n"
        "\t\t * returns E_INVAL (\"peer passed is NULL\") and drops the frame.\n"
        "\t\t *\n"
        "\t\t * Peerless monitor mgmt TX (real case): route through hidden\n"
        "\t\t * STA helper vdev on a workqueue (WMA mgmt send + desc/completion).\n"
        "\t\t */\n"
        "\t\tif (!mgmt_param.chanfreq && iface && iface->ch_freq)\n"
        "\t\t\tmgmt_param.chanfreq = iface->ch_freq;\n"
        "\n"
        "\t\tif (peer) {\n"
        "\t\t\tstatus = wlan_mgmt_txrx_mgmt_frame_tx(peer,\n"
        "\t\t\t\t\t\t      wma_handle->mac_context,\n"
        "\t\t\t\t\t\t      (qdf_nbuf_t)tx_frame,\n"
        "\t\t\t\t\t\t      NULL,\n"
        "\t\t\t\t\t\t      tx_frm_ota_comp_cb,\n"
        "\t\t\t\t\t\t      WLAN_UMAC_COMP_MLME,\n"
        "\t\t\t\t\t\t      &mgmt_param);\n"
        "\t\t\twlan_objmgr_peer_release_ref(peer, WLAN_MGMT_NB_ID);\n"
        "\t\t\tpeer = NULL;\n"
        "\t\t\twma_err_rl(\"mon_tx: MGMT_TXRX peer path vdev=%u freq=%u len=%u st=%d\",\n"
        "\t\t\t\t   vdev_id, mgmt_param.chanfreq, frmLen, status);\n"
        "\t\t} else if (iface && iface->vdev) {\n"
        "\t\t\tstatus = cupid_mon_helper_enqueue(wma_handle, vdev_id,\n"
        "\t\t\t\t\t\t\t  mgmt_param.chanfreq,\n"
        "\t\t\t\t\t\t\t  (qdf_nbuf_t)tx_frame);\n"
        "\t\t\tif (QDF_IS_STATUS_SUCCESS(status)) {\n"
        "\t\t\t\twma_handle->tx_frm_download_comp_cb = NULL;\n"
        "\t\t\t\twma_handle->umac_data_ota_ack_cb = NULL;\n"
        "\t\t\t\tdownld_comp_required = false;\n"
        "\t\t\t\twma_err_rl(\"mon_tx: queued to helper (no peer) vdev=%u freq=%u len=%u\",\n"
        "\t\t\t\t\t   vdev_id, mgmt_param.chanfreq, frmLen);\n"
        "\t\t\t} else {\n"
        "\t\t\t\twma_err_rl(\"mon_tx: helper enqueue failed vdev=%u st=%d\",\n"
        "\t\t\t\t\t   vdev_id, status);\n"
        "\t\t\t}\n"
        "\t\t} else {\n"
        "\t\t\tstatus = QDF_STATUS_E_INVAL;\n"
        "\t\t\twma_err_rl(\"mon_tx: no vdev for monitor mgmt tx (vdev=%u)\", vdev_id);\n"
        "\t\t}\n"
        "\t}"
    )
    assert wma_src.count(tx_anchor) == 1, "tx_anchor mismatch in wma_data.c"
    wma_src = wma_src.replace(tx_anchor, tx_replace, 1)
    wma_data_path.write_text(wma_src)
    print("OK: patched wma_data.c (v3 lifecycle + Pure DP + WMI + mon_stats)")
else:
    upgraded = False
    # Safety: helper-vdev setup crashes on some cupid FW; default off.
    old_def = (
        "static bool mon_helper_enable = false;\n"
        "module_param(mon_helper_enable, bool, 0644);\n"
        "MODULE_PARM_DESC(mon_helper_enable,\n"
        "\t\t \"Route peerless monitor TX via hidden AP helper vdev (1=on, 0=direct). \"\n"
        "\t\t \"Default off: helper-vdev setup is unstable on some cupid FW.\");"
    )
    new_def = (
        "static bool mon_helper_enable = true;\n"
        "module_param(mon_helper_enable, bool, 0644);\n"
        "MODULE_PARM_DESC(mon_helper_enable,\n"
        "\t\t \"Route peerless monitor TX via hidden helper vdev (1=on, 0=direct). \"\n"
        "\t\t \"Default on: STA helper + WMI mgmt TX path for OTA injection.\");"
    )
    if old_def in wma_src:
        wma_src = wma_src.replace(old_def, new_def, 1)
        upgraded = True
        print("OK: upgraded mon_helper_enable default to true (STA helper)")

    # Default direct_dp off: when helper is disabled this selects the
    # mgmt descriptor/WMI path (not raw DP-direct). When helper is
    # enabled it selects WMI mgmt cmd over Pure DP.
    old_dp_def = (
        "static bool mon_direct_dp = true;\n"
        "module_param(mon_direct_dp, bool, 0644);\n"
        "MODULE_PARM_DESC(mon_direct_dp,\n"
        "\t\t \"When helper is enabled: 1=Pure DP (cdp_tx_send_exc), 0=WMI mgmt cmd\");"
    )
    new_dp_def = (
        "static bool mon_direct_dp = false;\n"
        "module_param(mon_direct_dp, bool, 0644);\n"
        "MODULE_PARM_DESC(mon_direct_dp,\n"
        "\t\t \"When helper enabled: 1=Pure DP, 0=WMI mgmt. When helper disabled: 0=mgmt descriptor/WMI path (default), 1=DP-direct.\");"
    )
    if old_dp_def in wma_src:
        wma_src = wma_src.replace(old_dp_def, new_dp_def, 1)
        upgraded = True
        print("OK: upgraded mon_direct_dp default to false (mgmt descriptor/WMI path)")

    # Upgrade path: older patched trees had a broken helper-off branch that
    # called wma_mgmt_unified_cmd_send() directly with desc_id=0 (no mgmt-txrx
    # descriptor), producing "Mgmt descriptor unavailable for id 0" on every TX.
    if "mon_tx: DP_DIRECT_SUB" not in wma_src:
        old_tx = (
            "\tif (!peer && iface && iface->vdev) {\n"
            "\t\tif (!mgmt_param.chanfreq && iface->ch_freq)\n"
            "\t\t\tmgmt_param.chanfreq = iface->ch_freq;\n"
            "\t\tif (mon_helper_enable) {\n"
            "\t\t\tstatus = cupid_mon_helper_enqueue(wma_handle, vdev_id,\n"
            "\t\t\t\t\t\t\t  mgmt_param.chanfreq,\n"
            "\t\t\t\t\t\t\t  (qdf_nbuf_t)tx_frame);\n"
            "\t\t} else {\n"
            "\t\t\tstatus = wma_mgmt_unified_cmd_send(iface->vdev,\n"
            "\t\t\t\t\t\t\t   (qdf_nbuf_t)tx_frame,\n"
            "\t\t\t\t\t\t\t   0, &mgmt_param);\n"
            "\t\t}\n"
            "\t} else {\n"
            "\t\tstatus = wlan_mgmt_txrx_mgmt_frame_tx(peer,\n"
            "\t\t\t\t\t\t      wma_handle->mac_context,\n"
            "\t\t\t\t\t\t      (qdf_nbuf_t)tx_frame,\n"
            "\t\t\t\t\t\t      NULL,\n"
            "\t\t\t\t\t\t      tx_frm_ota_comp_cb,\n"
            "\t\t\t\t\t\t      WLAN_UMAC_COMP_MLME,\n"
            "\t\t\t\t\t\t      &mgmt_param);\n"
            "\t\tif (peer)\n"
            "\t\t\twlan_objmgr_peer_release_ref(peer, WLAN_MGMT_NB_ID);\n"
            "\t}"
        )
        new_tx = (
            "\tif (!peer && iface && iface->vdev && mon_helper_enable) {\n"
            "\t\t/* Monitor inject via hidden AP helper (DP/WMI). */\n"
            "\t\tif (!mgmt_param.chanfreq && iface->ch_freq)\n"
            "\t\t\tmgmt_param.chanfreq = iface->ch_freq;\n"
            "\t\tstatus = cupid_mon_helper_enqueue(wma_handle, vdev_id,\n"
            "\t\t\t\t\t\t\t  mgmt_param.chanfreq,\n"
            "\t\t\t\t\t\t\t  (qdf_nbuf_t)tx_frame);\n"
            "\t\tif (QDF_IS_STATUS_SUCCESS(status)) {\n"
            "\t\t\t/* Bypasses mgmt-txrx download-comp machinery. */\n"
            "\t\t\twma_handle->tx_frm_download_comp_cb = NULL;\n"
            "\t\t\twma_handle->umac_data_ota_ack_cb = NULL;\n"
            "\t\t\tdownld_comp_required = false;\n"
            "\t\t}\n"
            "\t} else if (!peer && iface && iface->vdev && mon_direct_dp) {\n"
            "\t\t/* Helper off: DP-direct TX on the monitor vdev itself\n"
            "\t\t * (POCO-style). Avoids helper-vdev setup and avoids the\n"
            "\t\t * old desc-id-0 mgmt-send path.\n"
            "\t\t */\n"
            "\t\tol_txrx_soc_handle soc = cds_get_context(QDF_MODULE_ID_SOC);\n"
            "\t\tstruct cdp_tx_exception_metadata tx_exc = {0};\n"
            "\t\tqdf_nbuf_t unsent;\n"
            "\n"
            "\t\tif (!mgmt_param.chanfreq && iface->ch_freq)\n"
            "\t\t\tmgmt_param.chanfreq = iface->ch_freq;\n"
            "\t\tqdf_nbuf_set_next((qdf_nbuf_t)tx_frame, NULL);\n"
            "\t\ttx_exc.peer_id = CDP_INVALID_PEER;\n"
            "\t\ttx_exc.tid = 0; /* best-effort; invalid TID OOBs tid_stats */\n"
            "\t\ttx_exc.tx_encap_type = htt_cmn_pkt_type_raw;\n"
            "\t\ttx_exc.sec_type = CDP_INVALID_SEC_TYPE;\n"
            "\t\t/* Default num_msdu_exception_desc may be 0, which makes\n"
            "\t\t * dp_tx_exception_limit_check() reject every frame.\n"
            "\t\t */\n"
            "\t\t{\n"
            "\t\t\tstatic int mon_exc_limit_done;\n"
            "\t\t\tif (!mon_exc_limit_done && soc) {\n"
            "\t\t\t\tcdp_soc_set_param(soc,\n"
            "\t\t\t\t\tDP_SOC_PARAM_MSDU_EXCEPTION_DESC, 4096);\n"
            "\t\t\t\tmon_exc_limit_done = 1;\n"
            "\t\t\t\twma_err_rl(\"mon_tx: bumped MSDU_EXCEPTION_DESC=4096\");\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t\tunsent = soc ? cdp_tx_send_exc(soc, vdev_id,\n"
            "\t\t\t\t\t       (qdf_nbuf_t)tx_frame,\n"
            "\t\t\t\t\t       &tx_exc)\n"
            "\t\t\t     : (qdf_nbuf_t)tx_frame;\n"
            "\t\tif (unsent) {\n"
            "\t\t\t/* common path below frees tx_frame on error */\n"
            "\t\t\tatomic64_inc(&g_cupid_mon.dp_failed);\n"
            "\t\t\twma_err_rl(\"mon_tx: DP_DIRECT_FAIL vdev=%u freq=%u len=%u fail=%lld\",\n"
            "\t\t\t\t   vdev_id, mgmt_param.chanfreq, frmLen,\n"
            "\t\t\t\t   atomic64_read(&g_cupid_mon.dp_failed));\n"
            "\t\t\tstatus = QDF_STATUS_E_FAILURE;\n"
            "\t\t} else {\n"
            "\t\t\tatomic64_inc(&g_cupid_mon.dp_submitted);\n"
            "\t\t\twma_err_rl(\"mon_tx: DP_DIRECT_SUB vdev=%u freq=%u len=%u sub=%lld\",\n"
            "\t\t\t\t   vdev_id, mgmt_param.chanfreq, frmLen,\n"
            "\t\t\t\t   atomic64_read(&g_cupid_mon.dp_submitted));\n"
            "\t\t\t/* Bypasses mgmt-txrx download-comp machinery. */\n"
            "\t\t\twma_handle->tx_frm_download_comp_cb = NULL;\n"
            "\t\t\twma_handle->umac_data_ota_ack_cb = NULL;\n"
            "\t\t\tdownld_comp_required = false;\n"
            "\t\t\tstatus = QDF_STATUS_SUCCESS;\n"
            "\t\t}\n"
            "\t} else {\n"
            "\t\t/* Helper off + DP off: normal mgmt-txrx path so a descriptor\n"
            "\t\t * is allocated/tracked and completions resolve correctly\n"
            "\t\t * (avoids the old desc-id-0 direct WMI mgmt send).\n"
            "\t\t */\n"
            "\t\tif (!peer && iface && iface->vdev &&\n"
            "\t\t    !mgmt_param.chanfreq && iface->ch_freq)\n"
            "\t\t\tmgmt_param.chanfreq = iface->ch_freq;\n"
            "\t\tstatus = wlan_mgmt_txrx_mgmt_frame_tx(peer,\n"
            "\t\t\t\t\t\t      wma_handle->mac_context,\n"
            "\t\t\t\t\t\t      (qdf_nbuf_t)tx_frame,\n"
            "\t\t\t\t\t\t      NULL,\n"
            "\t\t\t\t\t\t      tx_frm_ota_comp_cb,\n"
            "\t\t\t\t\t\t      WLAN_UMAC_COMP_MLME,\n"
            "\t\t\t\t\t\t      &mgmt_param);\n"
            "\t\twlan_objmgr_peer_release_ref(peer, WLAN_MGMT_NB_ID);\n"
            "\t}"
        )
        if old_tx not in wma_src:
            print("WARN: wma_data.c already patched but tx hook upgrade pattern not found; "
                  "check manually for desc-id-0 mgmt send path")
        else:
            wma_src = wma_src.replace(old_tx, new_tx, 1)
            upgraded = True
            print("OK: upgraded wma_data.c tx hook (DP-direct + mgmt-txrx fallback)")

    # Upgrade: 950ee06 DP-direct path missed MSDU exception-desc limit bump.
    # Default num_msdu_exception_desc may be 0, causing cdp_tx_send_exc() to
    # fail every frame (dp_tx_exception_limit_check). Fresh builds get the bump
    # via tx_replace/new_tx above; this handles already-patched source trees.
    # The exact old patterns only exist when the bump is absent.
    old_exc = (
        "\t\ttx_exc.sec_type = CDP_INVALID_SEC_TYPE;\n"
        "\t\tunsent = soc ? cdp_tx_send_exc(soc, vdev_id,\n"
        "\t\t\t\t\t       (qdf_nbuf_t)tx_frame,\n"
        "\t\t\t\t\t       &tx_exc)\n"
        "\t\t\t     : (qdf_nbuf_t)tx_frame;"
    )
    new_exc = (
        "\t\ttx_exc.sec_type = CDP_INVALID_SEC_TYPE;\n"
        "\t\t/* Default num_msdu_exception_desc may be 0, which makes\n"
        "\t\t * dp_tx_exception_limit_check() reject every frame.\n"
        "\t\t */\n"
        "\t\t{\n"
        "\t\t\tstatic int mon_exc_limit_done;\n"
        "\t\t\tif (!mon_exc_limit_done && soc) {\n"
        "\t\t\t\tcdp_soc_set_param(soc,\n"
        "\t\t\t\t\tDP_SOC_PARAM_MSDU_EXCEPTION_DESC, 4096);\n"
        "\t\t\t\tmon_exc_limit_done = 1;\n"
        "\t\t\t\twma_err_rl(\"mon_tx: bumped MSDU_EXCEPTION_DESC=4096\");\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t\tunsent = soc ? cdp_tx_send_exc(soc, vdev_id,\n"
        "\t\t\t\t\t       (qdf_nbuf_t)tx_frame,\n"
        "\t\t\t\t\t       &tx_exc)\n"
        "\t\t\t     : (qdf_nbuf_t)tx_frame;"
    )
    if old_exc in wma_src:
        wma_src = wma_src.replace(old_exc, new_exc, 1)
        upgraded = True
        print("OK: upgraded DP-direct TX with MSDU_EXCEPTION_DESC bump")

    # Helper DP path (g_cupid_mon.vdev_id / nbuf / sniffer cookie)
    old_hex = (
        "\t\t\ttx_exc.sec_type = CDP_INVALID_SEC_TYPE;\n"
        "\t\t\ttx_exc.is_tx_sniffer = 1;\n"
        "\t\t\ttx_exc.ppdu_cookie = desc_id;\n"
        "\n"
        "\t\t\tunsent = soc ? cdp_tx_send_exc(soc, g_cupid_mon.vdev_id,\n"
        "\t\t\t\t\t\t       nbuf, &tx_exc) : nbuf;"
    )
    new_hex = (
        "\t\t\ttx_exc.sec_type = CDP_INVALID_SEC_TYPE;\n"
        "\t\t\ttx_exc.is_tx_sniffer = 1;\n"
        "\t\t\ttx_exc.ppdu_cookie = desc_id;\n"
        "\t\t\t/* Default num_msdu_exception_desc may be 0. */\n"
        "\t\t\t{\n"
        "\t\t\t\tstatic int mon_exc_limit_done;\n"
        "\t\t\t\tif (!mon_exc_limit_done && soc) {\n"
        "\t\t\t\t\tcdp_soc_set_param(soc,\n"
        "\t\t\t\t\t\tDP_SOC_PARAM_MSDU_EXCEPTION_DESC, 4096);\n"
        "\t\t\t\t\tmon_exc_limit_done = 1;\n"
        "\t\t\t\t\twma_err_rl(\"mon_helper: bumped MSDU_EXCEPTION_DESC=4096\");\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\n"
        "\t\t\tunsent = soc ? cdp_tx_send_exc(soc, g_cupid_mon.vdev_id,\n"
        "\t\t\t\t\t\t       nbuf, &tx_exc) : nbuf;"
    )
    if old_hex in wma_src:
        wma_src = wma_src.replace(old_hex, new_hex, 1)
        upgraded = True
        print("OK: upgraded helper DP TX with MSDU_EXCEPTION_DESC bump")


    old_pool_helper = (
        "\t\t\t\t\twma_err_rl(\"mon_helper: bumped MSDU_EXCEPTION_DESC=4096\");\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\n"
        "\t\t\tunsent = soc ? cdp_tx_send_exc(soc, g_cupid_mon.vdev_id,\n"
        "\t\t\t\t\t\t       nbuf, &tx_exc) : nbuf;"
    )
    new_pool_helper = (
        "\t\t\t\t\twma_err_rl(\"mon_helper: bumped MSDU_EXCEPTION_DESC=4096\");\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\t\t\t/* V2 flow-control pool is not pre-mapped for monitor vdev.\n"
        "\t\t\t * Workqueue context: safe to call (may alloc). Reattach is ok.\n"
        "\t\t\t */\n"
        "\t\t\t{\n"
        "\t\t\t\tstatic uint8_t mon_pool_vdev = 0xFF;\n"
        "\t\t\t\tif (soc && mon_pool_vdev != g_cupid_mon.vdev_id) {\n"
        "\t\t\t\t\tQDF_STATUS __map_st = cdp_flow_pool_map(\n"
        "\t\t\t\t\t\tsoc, 0, g_cupid_mon.vdev_id);\n"
        "\t\t\t\t\twma_err_rl(\"mon_helper: flow_pool_map vdev=%u st=%d\",\n"
        "\t\t\t\t\t\t   g_cupid_mon.vdev_id, __map_st);\n"
        "\t\t\t\t\tmon_pool_vdev = g_cupid_mon.vdev_id;\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\n"
        "\t\t\tunsent = soc ? cdp_tx_send_exc(soc, g_cupid_mon.vdev_id,\n"
        "\t\t\t\t\t\t       nbuf, &tx_exc) : nbuf;"
    )
    if old_pool_helper in wma_src and "mon_helper: flow_pool_map vdev=%u st=%d" not in wma_src:
        wma_src = wma_src.replace(old_pool_helper, new_pool_helper, 1)
        upgraded = True
        print("OK: upgraded helper DP TX with monitor flow_pool_map")

    if upgraded:
        wma_data_path.write_text(wma_src)
    elif "mon_tx: DP_DIRECT_SUB" in wma_src:
        print("INFO: cupid_mon_helper_stop already present in wma_data.c")

# ---------------------------------------------------------------------------
# 3. Patch wma_mgmt.c (tagged desc_id completion hook)
# ---------------------------------------------------------------------------
wma_mgmt_src = wma_mgmt_path.read_text()
if "cupid_mon_helper_complete" not in wma_mgmt_src:
    mgmt_anchor = (
        "static int wma_process_mgmt_tx_completion(tp_wma_handle wma_handle,\n"
        "\t\t\t\t\t  uint32_t desc_id, uint32_t status)"
    )
    mgmt_decl = (
        "extern bool cupid_mon_helper_complete(tp_wma_handle wma_handle,\n"
        "\t\t\t\t      uint32_t desc_id, uint32_t status);\n\n"
        + mgmt_anchor
    )
    assert wma_mgmt_src.count(mgmt_anchor) == 1, "mgmt_anchor mismatch in wma_mgmt.c"
    wma_mgmt_src = wma_mgmt_src.replace(mgmt_anchor, mgmt_decl, 1)

    hook_anchor = "\tbuf = mgmt_txrx_get_nbuf(pdev, desc_id);"
    hook_replace = (
        "\tif (cupid_mon_helper_complete(wma_handle, desc_id, status))\n"
        "\t\treturn 0;\n\n"
        + hook_anchor
    )
    assert wma_mgmt_src.count(hook_anchor) == 1, "hook_anchor mismatch in wma_mgmt.c"
    wma_mgmt_src = wma_mgmt_src.replace(hook_anchor, hook_replace, 1)
    wma_mgmt_path.write_text(wma_mgmt_src)
    print("OK: patched wma_mgmt.c (tagged desc_id completion hook)")
else:
    print("INFO: cupid_mon_helper_complete already present in wma_mgmt.c")

# ---------------------------------------------------------------------------
# 4. Patch dp_tx.c (allow non-DATA raw frames + DP completion counter)
# ---------------------------------------------------------------------------
dtx_src = dp_tx_path.read_text()
if "cupid_mon_dp_release_notify" not in dtx_src:
    decl_anchor = "static void\ndp_tx_desc_release("
    decl_insert = "extern void cupid_mon_dp_release_notify(uint8_t comp_status);\n\n" + decl_anchor
    assert dtx_src.count(decl_anchor) == 1, "decl_anchor mismatch in dp_tx.c"
    dtx_src = dtx_src.replace(decl_anchor, decl_insert, 1)

    rel_anchor = "\tdp_tx_desc_free(soc, tx_desc, desc_pool_id);"
    rel_replace = (
        "\tif (tx_desc->flags & DP_TX_DESC_FLAG_TO_FW)\n"
        "\t\tcupid_mon_dp_release_notify(comp_status);\n"
        + rel_anchor
    )
    assert dtx_src.count(rel_anchor) == 1, "rel_anchor mismatch in dp_tx.c"
    dtx_src = dtx_src.replace(rel_anchor, rel_replace, 1)

    raw_anchor = (
        "\t/* Continue only if frames are of DATA type */\n"
        "\tif (!DP_FRAME_IS_DATA(qos_wh)) {\n"
        "\t\tDP_STATS_INC(vdev, tx_i.raw.invalid_raw_pkt_datatype, 1);\n"
        "\t\tdp_tx_debug(\"Pkt. recd is of not data type\");\n"
        "\t\tgoto error;\n"
        "\t}"
    )
    raw_replace = (
        "\t/* Allow non-DATA raw frames when tx_encap_type is RAW (monitor injection) */\n"
        "\tif (!DP_FRAME_IS_DATA(qos_wh) && vdev->tx_encap_type != htt_cmn_pkt_type_raw) {\n"
        "\t\tDP_STATS_INC(vdev, tx_i.raw.invalid_raw_pkt_datatype, 1);\n"
        "\t\tdp_tx_debug(\"Pkt. recd is of not data type\");\n"
        "\t\tgoto error;\n"
        "\t}"
    )
    assert dtx_src.count(raw_anchor) == 1, "raw_anchor mismatch in dp_tx.c"
    dtx_src = dtx_src.replace(raw_anchor, raw_replace, 1)

    dp_tx_path.write_text(dtx_src)
    print("OK: patched dp_tx.c (allow raw non-DATA + DP completion notify)")
else:
    print("INFO: cupid_mon_dp_release_notify already present in dp_tx.c")

# ---------------------------------------------------------------------------
# 5. Patch dp_main.c (dp_monitor_poll_tx_completions in dp_interrupt_timer)
# ---------------------------------------------------------------------------
dmain_src = dp_main_path.read_text()
if "dp_monitor_poll_tx_completions" not in dmain_src:
    timer_anchor = "static void dp_interrupt_timer(void *arg)"
    poll_fn = """static void dp_monitor_poll_tx_completions(struct dp_soc *soc)
{
\tuint32_t quota = 64, done;
\tint ctx, ring;

\tif (!soc || soc->intr_mode != DP_INTR_POLL ||
\t    !soc->cdp_soc.ol_ops || !soc->cdp_soc.ol_ops->get_con_mode ||
\t    soc->cdp_soc.ol_ops->get_con_mode() != QDF_GLOBAL_MONITOR_MODE)
\t\treturn;
\tfor (ctx = 0; ctx < wlan_cfg_get_num_contexts(soc->wlan_cfg_ctx); ctx++) {
\t\tstruct dp_intr *intr = &soc->intr_ctx[ctx];

\t\tfor (ring = 0; ring < MAX_TCL_DATA_RINGS; ring++) {
\t\t\tif (!(intr->tx_ring_mask & BIT(ring)) ||
\t\t\t    !soc->tx_comp_ring[ring].hal_srng)
\t\t\t\tcontinue;
\t\t\tdone = dp_tx_comp_handler(intr, soc,
\t\t\t\t\t\t  soc->tx_comp_ring[ring].hal_srng,
\t\t\t\t\t\t  ring, quota);
\t\t\tif (done)
\t\t\t\tintr->intr_stats.num_tx_ring_masks[ring]++;
\t\t\tif (done >= quota)
\t\t\t\treturn;
\t\t\tquota -= done;
\t\t}
\t}
}

"""
    assert dmain_src.count(timer_anchor) == 1, "timer_anchor mismatch in dp_main.c"
    dmain_src = dmain_src.replace(timer_anchor, poll_fn + timer_anchor, 1)

    call_anchor = "\tif (!qdf_atomic_read(&soc->cmn_init_done))\n\t\treturn;\n\n\tif (dp_monitor_is_chan_band_known(pdev)) {"
    call_replace = (
        "\tif (!qdf_atomic_read(&soc->cmn_init_done))\n"
        "\t\treturn;\n"
        "\tdp_monitor_poll_tx_completions(soc);\n\n"
        "\tif (dp_monitor_is_chan_band_known(pdev)) {"
    )
    assert dmain_src.count(call_anchor) == 1, "call_anchor mismatch in dp_main.c"
    dmain_src = dmain_src.replace(call_anchor, call_replace, 1)
    intr_guard_anchor = "\t\t\tdp_intr_id = soc->mon_intr_id_lmac_map[lmac_id];"
    intr_guard_replace = (
        intr_guard_anchor + "\n"
        "\t\t\tif (dp_intr_id >= wlan_cfg_get_num_contexts(soc->wlan_cfg_ctx))\n"
        "\t\t\t\tdp_intr_id = 0;"
    )
    if "if (dp_intr_id >= wlan_cfg_get_num_contexts(soc->wlan_cfg_ctx))" not in dmain_src.split("start_time = qdf_get_log_timestamp()")[0][-400:]:
        if intr_guard_anchor in dmain_src:
            assert dmain_src.count(intr_guard_anchor) == 1, "intr_guard_anchor mismatch in dp_main.c"
            dmain_src = dmain_src.replace(intr_guard_anchor, intr_guard_replace, 1)

    proc_guard_anchor = "\tstart_time = qdf_get_log_timestamp();"
    proc_guard_replace = (
        "\tif (dp_intr_id >= wlan_cfg_get_num_contexts(soc->wlan_cfg_ctx))\n"
        "\t\tdp_intr_id = 0;\n"
        + proc_guard_anchor
    )
    if proc_guard_anchor in dmain_src and "\tif (dp_intr_id >= wlan_cfg_get_num_contexts(soc->wlan_cfg_ctx))\n\t\tdp_intr_id = 0;\n\tstart_time = qdf_get_log_timestamp();" not in dmain_src:
        assert dmain_src.count(proc_guard_anchor) == 1, "proc_guard_anchor mismatch in dp_main.c"
        dmain_src = dmain_src.replace(proc_guard_anchor, proc_guard_replace, 1)

    # Upgrade: remove the broken work_done-anchored guard from d41df7df
    broken = (
        "\t\t\tif (dp_intr_id >= wlan_cfg_get_num_contexts(soc->wlan_cfg_ctx))\n"
        "\t\t\t\tdp_intr_id = 0;\n"
        "\t\t\t\twork_done = dp_monitor_process(soc,"
    )
    if broken in dmain_src:
        dmain_src = dmain_src.replace(broken, "\t\t\t\twork_done = dp_monitor_process(soc,", 1)
        print("OK: removed broken dp_intr_id guard before work_done")

    dp_main_path.write_text(dmain_src)
    print("OK: patched dp_main.c (dp_monitor_poll_tx_completions)")
else:
    print("INFO: dp_monitor_poll_tx_completions already present in dp_main.c")
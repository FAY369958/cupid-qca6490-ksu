#!/usr/bin/env python3
"""
Phase 1 Monitor Injection Port for Xiaomi 12 (cupid, qcacld-3.0 @ ac312f8b):
Derived from OnePlus 9 Pro (Madara273/Sakura.MTX-OP9-Pro, QCA6490 base):
  - wlan_hdd_main.c: radiotap TX validation, vdev_id guard, pData=buf, carrier_on
  - wma_data.c:      workqueue-backed hidden WMI_VDEV_TYPE_AP helper vdev with
                     htt_cmn_pkt_type_raw + self-peer + vdev_start + AUTH +
                     vdev_up, transmitting via wmi_mgmt_unified_cmd_send() with
                     tagged desc_id (0xE000 | seq)
  - wma_mgmt.c:      intercept tagged desc_id in wma_process_mgmt_tx_completion()
                     to log real FW status and free qdf_nbuf cleanly (no leak,
                     no "Mgmt descriptor unavailable" spam)
"""
import pathlib
import sys

hdd_path = pathlib.Path(sys.argv[1])
wma_data_path = hdd_path.parents[2] / "wma/src/wma_data.c"
wma_mgmt_path = hdd_path.parents[2] / "wma/src/wma_mgmt.c"

for p in (hdd_path, wma_data_path, wma_mgmt_path):
    if not p.exists():
        raise SystemExit(f"ERROR: missing expected file: {p}")

# ---------------------------------------------------------------------------
# 1. Patch wlan_hdd_main.c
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

    if src.count(ops_anchor) != 1:
        raise SystemExit("ERROR: could not uniquely match wlan_mon_drv_ops in wlan_hdd_main.c")
    src = src.replace(ops_anchor, ops_replacement, 1)
    print("OK: patched wlan_mon_drv_ops in wlan_hdd_main.c")
else:
    print("INFO: hdd_mon_hard_start_xmit already present in wlan_hdd_main.c")

if "mon_tx: carrier_on" not in src:
    old_open = """\t\thdd_err("hdd_wlan_start_modules() successful !");"""
    new_open = """\t\thdd_err("hdd_wlan_start_modules() successful !");
\t\tif (adapter->vdev_id != 0xFF) {
\t\t\tnetif_carrier_on(dev);
\t\t\tnetif_tx_start_all_queues(dev);
\t\t\thdd_err("mon_tx: carrier_on + tx_queues_started (vdev=%u mode=%d)",
\t\t\t\tadapter->vdev_id, adapter->device_mode);
\t\t} else {
\t\t\thdd_err("mon_tx: skip carrier_on (vdev=255 mode=%d)",
\t\t\t\tadapter->device_mode);
\t\t}"""
    if src.count(old_open) != 1:
        raise SystemExit("ERROR: could not uniquely match __hdd_mon_open anchor in wlan_hdd_main.c")
    src = src.replace(old_open, new_open, 1)
    print("OK: patched __hdd_mon_open in wlan_hdd_main.c")

hdd_path.write_text(src)

# ---------------------------------------------------------------------------
# 2. Patch wma_data.c with Phase 1 OP9P-style WMI_VDEV_TYPE_AP helper vdev
# ---------------------------------------------------------------------------
wma_src = wma_data_path.read_text()

if "cupid_mon_helper_complete" not in wma_src:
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
    if wma_src.count(inc_anchor) != 1:
        raise SystemExit("ERROR: could not match #include anchor in wma_data.c")
    wma_src = wma_src.replace(inc_anchor, inc_insert, 1)

    helper_code = r"""
/* -------------------------------------------------------------------------
 * Phase 1 Monitor Injection Helper (ported from OnePlus 9 Pro QCA6490 base)
 * Creates a hidden WMI_VDEV_TYPE_AP helper vdev with htt_cmn_pkt_type_raw
 * and a self-peer so QCA6490 firmware actually transmits injected frames.
 * ------------------------------------------------------------------------- */
#define CUPID_MON_DESC_TAG       0xE000U
#define CUPID_MON_DESC_TAG_MASK  0xF000U
#define CUPID_MON_DESC_SEQ_MASK  0x0FFFU
#define CUPID_MON_SLOT_COUNT     32U

static bool mon_helper_enable = true;
module_param(mon_helper_enable, bool, 0644);
MODULE_PARM_DESC(mon_helper_enable,
		 "Route peerless monitor TX via hidden AP helper vdev (1=on, 0=direct)");

static bool mon_direct_dp = true;
module_param(mon_direct_dp, bool, 0644);
MODULE_PARM_DESC(mon_direct_dp,
		 "Phase 2: inject via cdp_tx_send_exc (1=DP, 0=WMI)");

struct cupid_mon_slot {
	qdf_nbuf_t nbuf;
	uint16_t desc_id;
};

struct cupid_mon_helper_ctx {
	bool initialized;
	spinlock_t lock;
	struct mutex helper_lock;
	qdf_nbuf_queue_t pending;
	struct work_struct work;
	tp_wma_handle wma;
	uint8_t mon_vdev_id;
	uint32_t pending_freq;

	/* Helper vdev state (protected by helper_lock) */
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

	/* TX completion tracking (protected by lock) */
	uint16_t seq;
	struct cupid_mon_slot slots[CUPID_MON_SLOT_COUNT];
	atomic64_t submitted;
	atomic64_t completed_ok;
	atomic64_t completed_err;
};

static struct cupid_mon_helper_ctx g_cupid_mon;

static void cupid_mon_helper_destroy(tp_wma_handle wma)
{
	ol_txrx_soc_handle soc = cds_get_context(QDF_MODULE_ID_SOC);

	if (!wma || !wma->wmi_handle)
		return;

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
	if (!mon_mlme || !mon_chan || !mon_mac) {
		wma_err("mon_helper: missing mon vdev info (mlme=%pK chan=%pK mac=%pK)",
			mon_mlme, mon_chan, mon_mac);
		return QDF_STATUS_E_INVAL;
	}

	/* Find an unused vdev_id slot */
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
	if (g_cupid_mon.vdev_id == 0xFF) {
		wma_err("mon_helper: no free vdev_id slot (max=%d)", max_id);
		return QDF_STATUS_E_RESOURCES;
	}

	/* Distinct locally-administered MAC */
	qdf_mem_copy(g_cupid_mon.mac_addr, mon_mac, QDF_MAC_ADDR_SIZE);
	g_cupid_mon.mac_addr[0] = (g_cupid_mon.mac_addr[0] ^ 0x04) | 0x02;
	g_cupid_mon.mac_addr[0] &= ~0x01;
	g_cupid_mon.owner_mon_vdev_id = mon_vdev_id;

	create.vdev_id = g_cupid_mon.vdev_id;
	create.type = WMI_VDEV_TYPE_AP;
	create.nss_2g = 1;
	create.nss_5g = 1;
	status = wmi_unified_vdev_create_send(wma->wmi_handle,
					      g_cupid_mon.mac_addr, &create);
	if (QDF_IS_STATUS_ERROR(status)) {
		wma_err("mon_helper: vdev_create failed status=%d", status);
		goto fail;
	}
	g_cupid_mon.wmi_created = true;
	msleep(40);

	vdev_info.vdev_mac_addr = g_cupid_mon.mac_addr;
	vdev_info.vdev_id = g_cupid_mon.vdev_id;
	vdev_info.op_mode = wlan_op_mode_ap;
	vdev_info.subtype = wlan_op_subtype_none;
	status = cdp_vdev_attach(soc, wlan_objmgr_pdev_get_pdev_id(wma->pdev),
				 &vdev_info);
	if (QDF_IS_STATUS_ERROR(status)) {
		wma_err("mon_helper: cdp_vdev_attach failed status=%d", status);
		goto fail;
	}
	g_cupid_mon.dp_attached = true;

	encap.vdev_id = g_cupid_mon.vdev_id;
	encap.param_id = wmi_vdev_param_tx_encap_type;
	encap.param_value = htt_cmn_pkt_type_raw;
	status = wmi_unified_vdev_set_param_send(wma->wmi_handle, &encap);
	if (QDF_IS_STATUS_ERROR(status))
		wma_err("mon_helper: tx_encap_type=RAW failed status=%d (continuing)",
			status);

	status = cdp_peer_create(soc, g_cupid_mon.vdev_id,
				 g_cupid_mon.mac_addr);
	if (QDF_IS_STATUS_ERROR(status)) {
		wma_err("mon_helper: cdp_peer_create failed status=%d", status);
		goto fail;
	}
	g_cupid_mon.dp_peer_attached = true;

	peer.peer_addr = g_cupid_mon.mac_addr;
	peer.peer_type = WMI_PEER_TYPE_DEFAULT;
	peer.vdev_id = g_cupid_mon.vdev_id;
	status = wmi_unified_peer_create_send(wma->wmi_handle, &peer);
	if (QDF_IS_STATUS_ERROR(status)) {
		wma_err("mon_helper: fw peer_create failed status=%d", status);
		goto fail;
	}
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
	if (QDF_IS_STATUS_ERROR(status)) {
		wma_err("mon_helper: vdev_start failed status=%d freq=%u",
			status, chanfreq);
		goto fail;
	}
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
	if (QDF_IS_STATUS_ERROR(status)) {
		wma_err("mon_helper: vdev_up failed status=%d", status);
		goto fail;
	}
	g_cupid_mon.wmi_up = true;
	g_cupid_mon.chanfreq = chanfreq;
	g_cupid_mon.created = true;
	wma_err("mon_helper: READY helper_vdev=%u mon_vdev=%u freq=%u mac="
		QDF_MAC_ADDR_FMT,
		g_cupid_mon.vdev_id, mon_vdev_id, chanfreq,
		QDF_MAC_ADDR_REF(g_cupid_mon.mac_addr));
	return QDF_STATUS_SUCCESS;

fail:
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
		atomic64_inc(&g_cupid_mon.completed_ok);
	else
		atomic64_inc(&g_cupid_mon.completed_err);

	wma_err_rl("mon_helper: TX_COMP desc=0x%x status=%u matched=%d ok=%lld err=%lld",
		   desc_id, status, matched,
		   atomic64_read(&g_cupid_mon.completed_ok),
		   atomic64_read(&g_cupid_mon.completed_err));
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
		nbuf = qdf_nbuf_queue_remove(&g_cupid_mon.pending);
		wma = g_cupid_mon.wma;
		mon_vdev_id = g_cupid_mon.mon_vdev_id;
		chanfreq = g_cupid_mon.pending_freq;
		spin_unlock_irqrestore(&g_cupid_mon.lock, flags);

		if (!nbuf)
			break;

		if (!wma || !wma->wmi_handle || !mon_helper_enable) {
			qdf_nbuf_free(nbuf);
			continue;
		}

		status = cupid_mon_helper_ensure(wma, mon_vdev_id, chanfreq);
		if (QDF_IS_STATUS_ERROR(status)) {
			qdf_nbuf_free(nbuf);
			continue;
		}

		spin_lock_irqsave(&g_cupid_mon.lock, flags);
		desc_id = CUPID_MON_DESC_TAG |
			  ((++g_cupid_mon.seq) & CUPID_MON_DESC_SEQ_MASK);
		slot = &g_cupid_mon.slots[desc_id % CUPID_MON_SLOT_COUNT];
		if (slot->nbuf) {
			qdf_nbuf_free(slot->nbuf);
			slot->nbuf = NULL;
		}
		slot->nbuf = nbuf;
		slot->desc_id = desc_id;
		spin_unlock_irqrestore(&g_cupid_mon.lock, flags);

		if (mon_direct_dp) {
			ol_txrx_soc_handle soc = cds_get_context(QDF_MODULE_ID_SOC);
			struct cdp_tx_exception_metadata tx_exc = {0};
			qdf_nbuf_t unsent;
			uint16_t frm_len = (uint16_t)qdf_nbuf_len(nbuf);

			spin_lock_irqsave(&g_cupid_mon.lock, flags);
			if (slot->nbuf == nbuf && slot->desc_id == desc_id) {
				slot->nbuf = NULL;
				slot->desc_id = 0;
			}
			spin_unlock_irqrestore(&g_cupid_mon.lock, flags);

			qdf_nbuf_set_next(nbuf, NULL);
			tx_exc.peer_id = CDP_INVALID_PEER;
			tx_exc.tid = HTT_INVALID_TID;
			tx_exc.tx_encap_type = htt_cmn_pkt_type_raw;
			tx_exc.sec_type = CDP_INVALID_SEC_TYPE;
			tx_exc.is_tx_sniffer = 1;
			tx_exc.ppdu_cookie = desc_id;

			unsent = soc ? cdp_tx_send_exc(soc, g_cupid_mon.vdev_id,
						       nbuf, &tx_exc) : nbuf;
			if (unsent) {
				wma_err_rl("mon_helper: DP_FAIL vdev=%u freq=%u len=%u",
					   g_cupid_mon.vdev_id, chanfreq, frm_len);
				qdf_nbuf_free(unsent);
			} else {
				atomic64_inc(&g_cupid_mon.submitted);
				wma_err_rl("mon_helper: DP_SUB desc=0x%x vdev=%u freq=%u len=%u sub=%lld",
					   desc_id, g_cupid_mon.vdev_id, chanfreq,
					   frm_len,
					   atomic64_read(&g_cupid_mon.submitted));
			}
			continue;
		}

		params.tx_frame = nbuf;
		params.frm_len = (uint16_t)qdf_nbuf_len(nbuf);
		params.vdev_id = g_cupid_mon.vdev_id;
		params.chanfreq = (uint16_t)chanfreq;
		params.desc_id = desc_id;
		params.pdata = qdf_nbuf_data(nbuf);
		params.qdf_ctx = cds_get_context(QDF_MODULE_ID_QDF_DEVICE);

		if (!params.qdf_ctx) {
			wma_err_rl("mon_helper: qdf_ctx is NULL, dropping frame");
			status = QDF_STATUS_E_INVAL;
		} else {
			status = wmi_mgmt_unified_cmd_send(wma->wmi_handle, &params);
		}
		if (QDF_IS_STATUS_ERROR(status)) {
			spin_lock_irqsave(&g_cupid_mon.lock, flags);
			if (slot->nbuf == nbuf && slot->desc_id == desc_id) {
				slot->nbuf = NULL;
				slot->desc_id = 0;
			}
			spin_unlock_irqrestore(&g_cupid_mon.lock, flags);
			wma_err_rl("mon_helper: wmi_mgmt_unified_cmd_send fail=%d vdev=%u freq=%u",
				   status, params.vdev_id, chanfreq);
			qdf_nbuf_free(nbuf);
		} else {
			atomic64_inc(&g_cupid_mon.submitted);
			wma_err_rl("mon_helper: TX_SUB desc=0x%x vdev=%u freq=%u len=%u sub=%lld",
				   desc_id, params.vdev_id, chanfreq,
				   params.frm_len,
				   atomic64_read(&g_cupid_mon.submitted));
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

	if (!READ_ONCE(g_cupid_mon.initialized)) {
		spin_lock_init(&g_cupid_mon.lock);
		mutex_init(&g_cupid_mon.helper_lock);
		qdf_nbuf_queue_init(&g_cupid_mon.pending);
		INIT_WORK(&g_cupid_mon.work, cupid_mon_helper_work);
		WRITE_ONCE(g_cupid_mon.initialized, true);
	}

	spin_lock_irqsave(&g_cupid_mon.lock, flags);
	if (qdf_nbuf_queue_len(&g_cupid_mon.pending) >= 64) {
		spin_unlock_irqrestore(&g_cupid_mon.lock, flags);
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

extern QDF_STATUS wma_mgmt_unified_cmd_send(struct wlan_objmgr_vdev *vdev,
					    qdf_nbuf_t buf, uint32_t desc_id,
					    void *mgmt_tx_params);
"""

    proto_anchor = "QDF_STATUS wma_tx_packet("
    if wma_src.count(proto_anchor) != 1:
        raise SystemExit("ERROR: could not uniquely match wma_tx_packet in wma_data.c")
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
    if wma_src.count(tx_anchor) != 1:
        raise SystemExit("ERROR: could not uniquely match wlan_mgmt_txrx_mgmt_frame_tx in wma_data.c")
    wma_src = wma_src.replace(tx_anchor, tx_replace, 1)
    wma_data_path.write_text(wma_src)
    print("OK: patched wma_data.c (Phase 1 OP9P AP helper vdev + workqueue + desc_id tracking)")
else:
    print("INFO: cupid_mon_helper already present in wma_data.c")

# ---------------------------------------------------------------------------
# 3. Patch wma_mgmt.c to intercept tagged desc_id completions cleanly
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
    if wma_mgmt_src.count(mgmt_anchor) != 1:
        raise SystemExit("ERROR: could not match wma_process_mgmt_tx_completion in wma_mgmt.c")
    wma_mgmt_src = wma_mgmt_src.replace(mgmt_anchor, mgmt_decl, 1)

    hook_anchor = "\tbuf = mgmt_txrx_get_nbuf(pdev, desc_id);"
    hook_replace = (
        "\tif (cupid_mon_helper_complete(wma_handle, desc_id, status))\n"
        "\t\treturn 0;\n\n"
        + hook_anchor
    )
    if wma_mgmt_src.count(hook_anchor) != 1:
        raise SystemExit("ERROR: could not match mgmt_txrx_get_nbuf hook anchor in wma_mgmt.c")
    wma_mgmt_src = wma_mgmt_src.replace(hook_anchor, hook_replace, 1)
    wma_mgmt_path.write_text(wma_mgmt_src)
    print("OK: patched wma_mgmt.c (tagged desc_id completion hook)")
else:
    print("INFO: cupid_mon_helper_complete hook already present in wma_mgmt.c")
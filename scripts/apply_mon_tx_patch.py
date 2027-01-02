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
    ops_replacement = """/* cupid: hidden non-monitor injection vdev (ex18a-style).
 * Monitor-type vdev mgmt TX can be accepted by driver but dropped by FW.
 * Create a real STA adapter via HDD adapter path (NOT raw WMI hand-roll)
 * and route monitor mgmt TX through it.
 *
 * R2: creation is async (workqueue) so mon_open never blocks. Default OFF.
 */
static struct hdd_adapter *g_cupid_inject_adapter;
static struct hdd_adapter *g_cupid_inject_mon_adapter;
uint8_t g_cupid_inject_tx_vdev = 0xFF; /* visible to WMA (same module) */
static DEFINE_MUTEX(g_cupid_inject_lock);
static uint8_t g_cupid_inject_mac_nonce;
static bool g_cupid_inject_want;
static void cupid_mon_inject_work_fn(struct work_struct *work);
static DECLARE_WORK(g_cupid_inject_work, cupid_mon_inject_work_fn);

static int cupid_mon_inject_enable_set(const char *val, const struct kernel_param *kp)
{
	bool enabled;
	int ret;

	ret = kstrtobool(val, &enabled);
	if (ret)
		return ret;
	cupid_mon_inject_enable = enabled;
	if (enabled) {
		struct hdd_adapter *mon;

		mutex_lock(&g_cupid_inject_lock);
		mon = g_cupid_inject_mon_adapter;
		g_cupid_inject_want = true;
		mutex_unlock(&g_cupid_inject_lock);
		if (mon) {
			hdd_err_rl("cupid_inject: param enabled, scheduling async create mon_vdev=%u",
				   mon->vdev_id);
			schedule_work(&g_cupid_inject_work);
		} else {
			hdd_err_rl("cupid_inject: param enabled, will create when monitor opens");
		}
	} else {
		cupid_mon_clear_inject_adapter();
		hdd_err_rl("cupid_inject: param disabled, routing cleared");
	}
	return 0;
}

static const struct kernel_param_ops cupid_mon_inject_enable_ops = {
	.set = cupid_mon_inject_enable_set,
	.get = param_get_bool,
};

module_param_cb(mon_inject_enable, &cupid_mon_inject_enable_ops,
		&cupid_mon_inject_enable, 0644);
MODULE_PARM_DESC(mon_inject_enable,
		 "Create hidden HDD STA inject vdev (cupidinj0) for monitor mgmt TX. "
		 "Default OFF (方案C): HDD orphan adapter can trigger con_mode 4->0 reboot. "
		 "Use mon_helper_enable=1 (default, WMI-only) instead.");

static uint8_t cupid_mon_get_inject_vdev_id(void)
{
	uint8_t id;
	mutex_lock(&g_cupid_inject_lock);
	id = g_cupid_inject_tx_vdev;
	mutex_unlock(&g_cupid_inject_lock);
	return id;
}

static void cupid_mon_record_adapter(struct hdd_adapter *mon_adapter)
{
	if (!mon_adapter)
		return;
	mutex_lock(&g_cupid_inject_lock);
	g_cupid_inject_mon_adapter = mon_adapter;
	mutex_unlock(&g_cupid_inject_lock);
}

static void cupid_mon_clear_inject_adapter(void)
{
	/* Disable TX routing and prevent async create from using stale monitor
	 * adapter pointer during/after teardown. Keep inject STA adapter pointer
	 * to avoid leaking STA vdevs/netdevs across normal monitor down/up
	 * cycles (next enable can reuse it). After SSR use
	 * cupid_mon_forget_inject_adapter() before revive.
	 *
	 * Do NOT cancel_work_sync() here: this can run from hdd_stop/ndo_stop
	 * (RTNL may be held). The inject work may take RTNL via
	 * hdd_open_adapter/register_netdev, so syncing here can deadlock ->
	 * watchdog reboot. Flags are enough: work checks want/enable/mon.
	 */
	mutex_lock(&g_cupid_inject_lock);
	g_cupid_inject_want = false;
	g_cupid_inject_tx_vdev = 0xFF;
	g_cupid_inject_mon_adapter = NULL;
	mutex_unlock(&g_cupid_inject_lock);
}

static void cupid_mon_forget_inject_adapter(void)
{
	/* SSR/revive reset. Do NOT cancel_work_sync(): may be called from paths
	 * that cannot safely wait for RTNL-taking inject work. Flags prevent
	 * stale work from publishing routing.
	 */
	mutex_lock(&g_cupid_inject_lock);
	g_cupid_inject_want = false;
	g_cupid_inject_adapter = NULL;
	g_cupid_inject_mon_adapter = NULL;
	g_cupid_inject_tx_vdev = 0xFF;
	g_cupid_inject_mac_nonce++;
	mutex_unlock(&g_cupid_inject_lock);
}

static void cupid_mon_schedule_inject(struct hdd_adapter *mon_adapter)
{
	/* v69: NO hidden vdev creation. Use monitor vdev directly for TX. */
	hdd_err_rl("cupid_inject: v69 no-op; monitor vdev used directly for TX");
	return;
	if (!cupid_mon_inject_enable || !mon_adapter)
		return;
	mutex_lock(&g_cupid_inject_lock);
	g_cupid_inject_mon_adapter = mon_adapter;
	g_cupid_inject_want = true;
	mutex_unlock(&g_cupid_inject_lock);
	schedule_work(&g_cupid_inject_work);
	hdd_err_rl("cupid_inject: scheduled async create mon_vdev=%u",
		   mon_adapter->vdev_id);
}

static int cupid_mon_ensure_inject_vdev(struct hdd_adapter *mon_adapter)
{
	/* v68: helper route handles TX; no cupidinj0 creation. */
	extern bool cupid_mon_helper_route_active(void);
	if (cupid_mon_helper_route_active())
		return 0;

	struct hdd_context *hdd_ctx = NULL;
	struct hdd_adapter *inj = NULL;
	struct hdd_adapter_create_param params = {0};
	uint8_t mac[QDF_MAC_ADDR_SIZE];
	uint8_t mon_mac[QDF_MAC_ADDR_SIZE];
	uint8_t *base_mac;
	uint8_t nonce;
	bool have_mon_mac = false;
	int ret;

	if (!cupid_mon_inject_enable)
		return -EOPNOTSUPP;
	if (!mon_adapter)
		return -EINVAL;

	/* Snapshot under lock to avoid racing monitor teardown/mode switch.
	 * Do not dereference mon_adapter before confirming it is still current.
	 */
	mutex_lock(&g_cupid_inject_lock);
	if (!g_cupid_inject_want || !cupid_mon_inject_enable ||
	    !g_cupid_inject_mon_adapter || g_cupid_inject_mon_adapter != mon_adapter) {
		mutex_unlock(&g_cupid_inject_lock);
		return -EAGAIN;
	}
	if (g_cupid_inject_adapter &&
	    g_cupid_inject_adapter->magic == WLAN_HDD_ADAPTER_MAGIC &&
	    g_cupid_inject_adapter->vdev_id != 0xFF &&
	    test_bit(SME_SESSION_OPENED, &g_cupid_inject_adapter->event_flags)) {
		g_cupid_inject_tx_vdev = g_cupid_inject_adapter->vdev_id;
		mutex_unlock(&g_cupid_inject_lock);
		return 0;
	}
	/* stale/incomplete cached adapter: clear routing, keep creation below */
	g_cupid_inject_adapter = NULL;
	g_cupid_inject_tx_vdev = 0xFF;
	hdd_ctx = WLAN_HDD_GET_CTX(mon_adapter);
	qdf_mem_zero(mon_mac, sizeof(mon_mac));
	if (mon_adapter->mac_addr.bytes[0] || mon_adapter->mac_addr.bytes[5]) {
		qdf_mem_copy(mon_mac, mon_adapter->mac_addr.bytes, QDF_MAC_ADDR_SIZE);
		have_mon_mac = true;
	}
	nonce = g_cupid_inject_mac_nonce;
	mutex_unlock(&g_cupid_inject_lock);

	if (!hdd_ctx) {
		hdd_err_rl("cupid_inject: no hdd_ctx");
		return -EINVAL;
	}

	base_mac = wlan_hdd_get_intf_addr(hdd_ctx, QDF_STA_MODE);
	if (have_mon_mac) {
		mac[0] = (mon_mac[0] | 0x02) & 0xFE;
		mac[1] = mon_mac[1];
		mac[2] = mon_mac[2];
		mac[3] = mon_mac[3];
		mac[4] = mon_mac[4];
		mac[5] = mon_mac[5] ^ 0x5A;
	} else if (base_mac) {
		qdf_mem_copy(mac, base_mac, QDF_MAC_ADDR_SIZE);
		/* locally-administered unique MAC (avoid collision with real STA). */
		mac[0] = (mac[0] | 0x02) & 0xFE;
		mac[5] ^= 0x5A;
	} else {
		hdd_err_rl("cupid_inject: no STA/mac available");
		return -EIO;
	}
	mac[4] ^= nonce;

	/* Process-context workqueue, not ndo_open/RTNL callback. Use normal
	 * rtnl_held=false path so register_netdev() handles RTNL itself.
	 */
	inj = hdd_open_adapter(hdd_ctx, QDF_STA_MODE, "cupidinj%d", mac,
			       NET_NAME_UNKNOWN, false, &params);
	if (!inj) {
		hdd_err_rl("cupid_inject: hdd_open_adapter failed");
		return -EIO;
	}

	ret = hdd_start_adapter(inj);
	if (ret) {
		hdd_err_rl("cupid_inject: hdd_start_adapter failed ret=%d vdev=%u",
			   ret, inj->vdev_id);
		/* Opened but start failed: keep pointer for debug; do not route TX. */
		mutex_lock(&g_cupid_inject_lock);
		if (g_cupid_inject_mon_adapter == mon_adapter) {
			g_cupid_inject_adapter = inj;
			g_cupid_inject_tx_vdev = 0xFF;
		}
		mutex_unlock(&g_cupid_inject_lock);
		return ret;
	}

	mutex_lock(&g_cupid_inject_lock);
	if (!g_cupid_inject_want || !cupid_mon_inject_enable ||
	    g_cupid_inject_mon_adapter != mon_adapter) {
		/* Monitor went down / mode changed while we were creating.
		 * Keep adapter but do not route TX; next up can reuse or SSR can revive.
		 */
		if (g_cupid_inject_mon_adapter == mon_adapter || !g_cupid_inject_adapter)
			g_cupid_inject_adapter = inj;
		if (g_cupid_inject_mon_adapter != mon_adapter)
			g_cupid_inject_tx_vdev = 0xFF;
		else
			g_cupid_inject_tx_vdev = 0xFF;
		mutex_unlock(&g_cupid_inject_lock);
		hdd_err_rl("cupid_inject: created but no longer wanted vdev_id=%u",
			   inj->vdev_id);
		return -ECANCELED;
	}
	g_cupid_inject_adapter = inj;
	g_cupid_inject_tx_vdev = inj->vdev_id;
	mutex_unlock(&g_cupid_inject_lock);
	hdd_err_rl("cupid_inject: hidden STA vdev ready vdev_id=%u mac=" QDF_MAC_ADDR_FMT,
		   inj->vdev_id, QDF_MAC_ADDR_REF(mac));
	return 0;
}

static void cupid_mon_inject_work_fn(struct work_struct *work)
{
	struct hdd_adapter *mon;
	int ret;

	if (!cupid_mon_inject_enable)
		return;
	/* v68: helper route handles TX; never create cupidinj0. */
	extern bool cupid_mon_helper_route_active(void);
	if (cupid_mon_helper_route_active())
		return;
	mutex_lock(&g_cupid_inject_lock);
	mon = g_cupid_inject_mon_adapter;
	if (!g_cupid_inject_want || !mon) {
		mutex_unlock(&g_cupid_inject_lock);
		return;
	}
	/* Keep lock discipline simple: snapshot pointer, but all publication is
	 * guarded by want/enable/adapter checks inside ensure(). */
	mutex_unlock(&g_cupid_inject_lock);

	ret = cupid_mon_ensure_inject_vdev(mon);
	/* Re-check before logging/publishing meaning: ensure() already refused
	 * to publish when !want/!enable. */
	hdd_err_rl("cupid_inject: async ensure ret=%d inj_vdev=%u want=%d",
		   ret, cupid_mon_get_inject_vdev_id(),
		   READ_ONCE(g_cupid_inject_want) ? 1 : 0);
}
static netdev_tx_t __hdd_mon_hard_start_xmit(struct sk_buff *skb,
					      struct net_device *net_dev)
{
	struct hdd_adapter *adapter = WLAN_HDD_GET_PRIV_PTR(net_dev);
	uint8_t *buf = NULL;
	void *pkt = NULL;
	void *wma_ctx;
	uint16_t frm_len;
	uint16_t rtap_len = 0;
	uint8_t *frame_ptr;
	QDF_STATUS status;
	uint8_t tx_vdev_id;

	if (!skb || !adapter) {
		if (skb)
			kfree_skb(skb);
		return NETDEV_TX_OK;
	}
	if (skb_linearize(skb)) {
		kfree_skb(skb);
		return NETDEV_TX_OK;
	}
	if (skb->len < 24) {
		kfree_skb(skb);
		return NETDEV_TX_OK;
	}
	/* Ignore non-radiotap kernel traffic on monitor interface */
	if (skb->len < 8 || skb->data[0] != 0 || skb->data[1] != 0) {
		kfree_skb(skb);
		return NETDEV_TX_OK;
	}
	rtap_len = skb->data[2] | (skb->data[3] << 8);
	if (rtap_len < 8 || rtap_len >= skb->len) {
		hdd_err_rl("%s: drop: bad rtap_len=%u skb->len=%u",
			   __func__, rtap_len, skb->len);
		kfree_skb(skb);
		return NETDEV_TX_OK;
	}
	if (adapter->vdev_id == 0xFF) {
		hdd_err_rl("%s: drop: invalid vdev_id=255", __func__);
		kfree_skb(skb);
		return NETDEV_TX_OK;
	}

	frame_ptr = skb->data + rtap_len;
	frm_len = (uint16_t)(skb->len - rtap_len);
	if (frm_len < 24 || frm_len > 2352) {
		kfree_skb(skb);
		return NETDEV_TX_OK;
	}

	wma_ctx = __cds_get_context(QDF_MODULE_ID_WMA, __func__);
	if (!wma_ctx) {
		kfree_skb(skb);
		return NETDEV_TX_OK;
	}

	status = cds_packet_alloc(frm_len, (void **)&buf, &pkt);
	if (!QDF_IS_STATUS_SUCCESS(status) || !buf || !pkt) {
		kfree_skb(skb);
		return NETDEV_TX_OK;
	}

	qdf_mem_copy(buf, frame_ptr, frm_len);
	kfree_skb(skb);

	/* ex18a: prefer hidden non-monitor STA inject vdev.
	 * Creation is in mon_open (process context), not TX path.
	 * Keep monitor vdev as fallback for debug/old behavior.
	 *
	 * Pass monitor vdev_id to wma_tx_packet so WMA keeps monitor
	 * chanfreq/context; WMA routes peerless mgmt TX to inject vdev
	 * via g_cupid_inject_tx_vdev global.
	 */
	tx_vdev_id = adapter->vdev_id;
	if (adapter->device_mode == QDF_MONITOR_MODE) {
		uint8_t inj = cupid_mon_get_inject_vdev_id();
		if (inj != 0xFF)
			tx_vdev_id = inj;
		else
			hdd_err_rl("cupid_inject: no inject vdev, fallback mon_vdev=%u",
				   adapter->vdev_id);
	}

	status = wma_tx_packet(wma_ctx, pkt, frm_len,
			       TXRX_FRM_802_11_MGMT, ANI_TXDIR_TODS,
			       0, NULL, buf, NULL, NULL,
			       0, adapter->vdev_id, false, 0,
			       0, 0);
	hdd_err_rl("%s: mon_tx status=%d frm_len=%u rtap=%u mon_vdev=%u tx_vdev=%u mode=%d",
		   __func__, status, frm_len, rtap_len,
		   adapter->vdev_id, tx_vdev_id, adapter->device_mode);

	return NETDEV_TX_OK;
}

static netdev_tx_t hdd_mon_hard_start_xmit(struct sk_buff *skb,
					    struct net_device *net_dev)
{
	netdev_tx_t ret;
	struct osif_vdev_sync *vdev_sync;
	int sync_ret;

	sync_ret = osif_vdev_sync_trans_start(net_dev, &vdev_sync);
	if (sync_ret) {
		hdd_err_rl("%s: drop: osif_vdev_sync_trans_start failed ret=%d len=%u",
			   __func__, sync_ret, skb ? skb->len : 0);
		if (skb)
			kfree_skb(skb);
		return NETDEV_TX_OK;
	}

	ret = __hdd_mon_hard_start_xmit(skb, net_dev);
	osif_vdev_sync_trans_stop(vdev_sync);
	return ret;
}

static const struct net_device_ops wlan_mon_drv_ops = {
	.ndo_open = hdd_mon_open,
	.ndo_stop = hdd_stop,
	.ndo_get_stats = hdd_get_stats,
	.ndo_start_xmit = hdd_mon_hard_start_xmit,
};"""
    assert src.count(ops_anchor) == 1, "ops_anchor mismatch in wlan_hdd_main.c"
    src = src.replace(ops_anchor, ops_replacement, 1)
    print("OK: patched wlan_mon_drv_ops in wlan_hdd_main.c")
else:
    print("INFO: hdd_mon_hard_start_xmit already present in wlan_hdd_main.c")

# ex18a: forward decls for inject-vdev helpers (defs emitted near mon ops).


# Upgrade: old decl block may miss cupid_mon_inject_enable forward decl.
# Upgrade: existing source may have decl without default initializer or duplicate decl.
# 方案C: default must remain false (HDD orphan adapter causes con_mode reboot on cupid).
if "/* cupid ex18a forward decls" in src:
    _decl_block = src.split("/* cupid ex18a forward decls",1)[1].split("struct hdd_adapter *hdd_open_adapter")[0]
    if "static bool cupid_mon_inject_enable = false;" not in _decl_block:
        if "static bool cupid_mon_inject_enable = true;" in _decl_block:
            src = src.replace(
                "static bool cupid_mon_inject_enable = true;",
                "static bool cupid_mon_inject_enable = false;",
                1)
            print("OK: upgraded cupid_mon_inject_enable default to false (方案C)")
        elif "static bool cupid_mon_inject_enable;" in _decl_block:
            src = src.replace(
                "static bool cupid_mon_inject_enable;",
                "static bool cupid_mon_inject_enable = false;",
                1)
            print("OK: set cupid_mon_inject_enable default to false (方案C)")
        else:
            src = src.replace(
                "/* cupid ex18a forward decls (defs placed near mon ops) */\n",
                "/* cupid ex18a forward decls (defs placed near mon ops) */\n"
                "static bool cupid_mon_inject_enable = false;\n",
                1)
            print("OK: added missing cupid_mon_inject_enable default false (方案C)")
    # dedupe accidental duplicate decl line
    dup = "static bool cupid_mon_inject_enable = false;\nstatic bool cupid_mon_inject_enable = false;\n"
    if dup in src:
        src = src.replace(dup, "static bool cupid_mon_inject_enable = false;\n", 1)
        print("OK: deduped cupid_mon_inject_enable decl")
# Ensure workqueue include present for async inject.
if "#include <linux/workqueue.h>" not in src:
    inc_anchor = '#include <linux/etherdevice.h>'
    if inc_anchor in src:
        src = src.replace(inc_anchor, inc_anchor + '\n#include <linux/workqueue.h>', 1)
        print("OK: added linux/workqueue.h include to wlan_hdd_main.c")

# Upgrade: old decl block may miss cupid_mon_schedule_inject forward decl.
if "/* cupid ex18a forward decls" in src and "static void cupid_mon_schedule_inject(struct hdd_adapter *mon_adapter);" not in src.split("/* cupid ex18a forward decls",1)[1].split("static uint8_t cupid_mon_get_inject_vdev_id")[0]:
    src = src.replace(
        "static uint8_t cupid_mon_get_inject_vdev_id(void);",
        "static void cupid_mon_schedule_inject(struct hdd_adapter *mon_adapter);\nstatic uint8_t cupid_mon_get_inject_vdev_id(void);",
        1)
    print("OK: added missing cupid_mon_schedule_inject forward decl")

# Upgrade: old decl block may miss hdd_open_adapter forward decl.
if "/* cupid ex18a forward decls" in src and "struct hdd_adapter *hdd_open_adapter(struct hdd_context *hdd_ctx," not in src.split("/* cupid ex18a forward decls",1)[1].split("static int cupid_mon_ensure_inject_vdev")[0]:
    src = src.replace(
        "/* cupid ex18a forward decls (defs placed near mon ops) */\n",
        "/* cupid ex18a forward decls (defs placed near mon ops) */\n"
        "struct hdd_adapter *hdd_open_adapter(struct hdd_context *hdd_ctx,\n"
        "\t\t\t\t     uint8_t session_type,\n"
        "\t\t\t\t     const char *iface_name,\n"
        "\t\t\t\t     tSirMacAddr mac_addr,\n"
        "\t\t\t\t     unsigned char name_assign_type,\n"
        "\t\t\t\t     bool rtnl_held,\n"
        "\t\t\t\t     struct hdd_adapter_create_param *params);\n",
        1)
    print("OK: added missing hdd_open_adapter forward decl to cupid inject decls")
if "/* cupid ex18a forward decls" not in src:
    # Ensure mutex/workqueue APIs are available.
    for inc in ['#include <linux/mutex.h>', '#include <linux/workqueue.h>']:
        if inc not in src:
            inc_anchor = '#include <linux/etherdevice.h>'
            if inc_anchor in src:
                src = src.replace(inc_anchor, inc_anchor + '\n' + inc, 1)
                print(f"OK: added {inc} include to wlan_hdd_main.c")
            else:
                inc_anchor2 = '#include <linux/kernel.h>'
                if inc_anchor2 in src:
                    src = src.replace(inc_anchor2, inc_anchor2 + '\n' + inc, 1)
                    print(f"OK: added {inc} include to wlan_hdd_main.c (fallback)")
                else:
                    print(f"WARN: could not add {inc} include to wlan_hdd_main.c")
    decl_anchor = "static int __hdd_mon_open(struct net_device *dev)"
    decls = """/* cupid ex18a forward decls (defs placed near mon ops) */
static bool cupid_mon_inject_enable = false;
struct hdd_adapter *hdd_open_adapter(struct hdd_context *hdd_ctx,
				     uint8_t session_type,
				     const char *iface_name,
				     tSirMacAddr mac_addr,
				     unsigned char name_assign_type,
				     bool rtnl_held,
				     struct hdd_adapter_create_param *params);
static int cupid_mon_ensure_inject_vdev(struct hdd_adapter *mon_adapter);
static void cupid_mon_schedule_inject(struct hdd_adapter *mon_adapter);
static uint8_t cupid_mon_get_inject_vdev_id(void);
extern void cupid_mon_helper_stop(void);
extern bool cupid_mon_helper_route_active(void);
static void cupid_mon_clear_inject_adapter(void);
static void cupid_mon_forget_inject_adapter(void);
static void cupid_mon_record_adapter(struct hdd_adapter *mon_adapter);

"""
    if src.count(decl_anchor) == 1:
        src = src.replace(decl_anchor, decls + decl_anchor, 1)
        print("OK: added cupid inject forward decls in wlan_hdd_main.c")
    else:
        print("WARN: mon_open decl anchor not found for cupid inject forward decls")
else:
    print("INFO: cupid inject forward decls already present")

if "mon_tx: carrier_on" not in src:
    old_open = """\t\thdd_err("hdd_wlan_start_modules() successful !");"""
    new_open = """		hdd_err("hdd_wlan_start_modules() successful !");
		/* ex18a: prepare hidden non-monitor STA vdev for mgmt injection.
		 * Process context only. Default OFF (can hang on some FW).
		 * Enable only after confirming FW accepts this vdev lifecycle.
		 */
		cupid_mon_record_adapter(adapter);
		if (cupid_mon_inject_enable) {
			cupid_mon_schedule_inject(adapter);
			hdd_err_rl("cupid_inject: monitor up, auto-scheduled inject create (mon_inject_enable=1) mon_vdev=%u",
				   adapter->vdev_id);
		} else {
			hdd_err_rl("cupid_inject: monitor up (mon_inject_enable=0) mon_vdev=%u; write mon_inject_enable=1 to schedule",
				   adapter->vdev_id);
		}
		if (adapter->vdev_id != 0xFF) {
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
elif "cupid_inject: ensure_inject_vdev" not in src:
    # Source already has mon_tx carrier_on patch but not ex18a inject hook.
    inj_anchor = """		hdd_err("hdd_wlan_start_modules() successful !");
		if (adapter->vdev_id != 0xFF) {"""
    inj_replace = """		hdd_err("hdd_wlan_start_modules() successful !");
		/* ex18a: prepare hidden non-monitor STA vdev for mgmt injection.
		 * Process context only. Default OFF (can hang on some FW).
		 * Enable only after confirming FW accepts this vdev lifecycle.
		 */
		if (cupid_mon_inject_enable) {
			cupid_mon_schedule_inject(adapter);
			hdd_err_rl("cupid_inject: ex18a HDD inject enabled, async create scheduled mon_vdev=%u",
				   adapter->vdev_id);
		} else {
			hdd_err_rl("cupid_inject: ex18a HDD inject disabled (mon_inject_enable=0) mon_vdev=%u; helper route is 方案C default",
				   adapter->vdev_id);
		}
		/* 方案C: helper WMI-only route is default (no HDD orphan vdev).
		 * Actual helper vdev creation happens lazily on first TX when chanfreq is known.
		 */
		hdd_err_rl("cupid_inject: 方案C helper route default active (WMI-only, no orphan HDD vdev) mon_vdev=%u",
			   adapter->vdev_id);
		if (adapter->vdev_id != 0xFF) {"""
    if inj_anchor in src:
        src = src.replace(inj_anchor, inj_replace, 1)
        print("OK: added cupid inject ensure hook to existing mon_open patch")
    elif "cupid_mon_schedule_inject(adapter);" not in src and "cupid_mon_ensure_inject_vdev" not in src:
        print("WARN: could not add cupid inject ensure hook (anchor not found)")
    else:
        print("INFO: cupid inject ensure path already present (auto-schedule)")
elif "mon_tx: raw_encap" not in src:
    # Upgrade already-patched source tree: inject raw encap before carrier_on.
    carrier_anchor = """\t\tif (adapter->vdev_id != 0xFF) {
\t\t\tnetif_carrier_on(dev);
\t\t\tnetif_tx_start_all_queues(dev);
\t\t\thdd_err("mon_tx: carrier_on + tx_queues_started (vdev=%u mode=%d)",
\t\t\t\tadapter->vdev_id, adapter->device_mode);
\t\t} else {"""
    carrier_replace = """		if (adapter->vdev_id != 0xFF) {
			/* ex18a: prepare hidden non-monitor STA vdev for mgmt injection. */
			{
				int __inj_ret = cupid_mon_ensure_inject_vdev(adapter);
				hdd_err_rl("cupid_inject: ensure_inject_vdev ret=%d mon_vdev=%u inj_vdev=%u",
					   __inj_ret, adapter->vdev_id,
					   cupid_mon_get_inject_vdev_id());
			}
			void *soc = cds_get_context(QDF_MODULE_ID_SOC);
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

# ex18a: if source already has carrier_on but not inject hook, add it.
if ("mon_tx: carrier_on" in src and
    "cupid_inject: ensure_inject_vdev" not in src and
    "cupid_inject: enabled, async create scheduled" not in src and
    "cupid_mon_schedule_inject(adapter);" not in src):
    inj_anchor = """		hdd_err("hdd_wlan_start_modules() successful !");
		if (adapter->vdev_id != 0xFF) {"""
    inj_replace = """		hdd_err("hdd_wlan_start_modules() successful !");
		/* ex18a: prepare hidden non-monitor STA vdev for mgmt injection.
		 * Process context only. Default OFF (can hang on some FW).
		 * Enable only after confirming FW accepts this vdev lifecycle.
		 */
		if (cupid_mon_inject_enable) {
			cupid_mon_schedule_inject(adapter);
			hdd_err_rl("cupid_inject: ex18a HDD inject enabled, async create scheduled mon_vdev=%u",
				   adapter->vdev_id);
		} else {
			hdd_err_rl("cupid_inject: ex18a HDD inject disabled (mon_inject_enable=0) mon_vdev=%u; helper route is 方案C default",
				   adapter->vdev_id);
		}
		if (adapter->vdev_id != 0xFF) {"""
    if inj_anchor in src:
        src = src.replace(inj_anchor, inj_replace, 1)
        print("OK: upgraded existing __hdd_mon_open with ex18a inject ensure hook")
    elif "cupid_mon_schedule_inject(adapter);" in src and ("auto-scheduled inject create" in src or "ex18a HDD inject enabled" in src):
        print("OK: ex18a async inject hook already present in __hdd_mon_open")
    elif "cupid_mon_record_adapter(adapter);" in src and "write mon_inject_enable=1 to schedule" in src and "cupid_mon_schedule_inject(adapter);" not in src.split("static int __hdd_mon_open")[1].split("hdd_wlan_start_modules")[0]:
        # Upgrade: old hook only recorded adapter (default off manual). Add auto-schedule.
        old_manual = """		cupid_mon_record_adapter(adapter);
		hdd_err_rl("cupid_inject: monitor up (mon_inject_enable=%d) mon_vdev=%u; write mon_inject_enable=1 to schedule",
			   cupid_mon_inject_enable ? 1 : 0, adapter->vdev_id);"""
        new_auto = """		cupid_mon_record_adapter(adapter);
		if (cupid_mon_inject_enable) {
			cupid_mon_schedule_inject(adapter);
			hdd_err_rl("cupid_inject: monitor up, auto-scheduled ex18a HDD inject create (mon_inject_enable=1) mon_vdev=%u",
				   adapter->vdev_id);
		} else {
			hdd_err_rl("cupid_inject: monitor up (ex18a_hdd=%d) mon_vdev=%u; 方案C default helper route active",
				   cupid_mon_inject_enable ? 1 : 0, adapter->vdev_id);
		}"""
        if old_manual in src:
            src = src.replace(old_manual, new_auto, 1)
            print("OK: upgraded mon_open hook to auto-schedule inject vdev")
        else:
            print("WARN: could not auto-upgrade mon_open hook to auto-schedule")
    elif "cupid_mon_schedule_inject(adapter);" in src or "cupid_mon_record_adapter(adapter);" in src:
        print("OK: ex18a async inject hook already present in __hdd_mon_open")
    else:
        print("WARN: could not add ex18a inject hook to existing mon_open")

# Upgrade: broken R2 manual-trigger inserted direct g_cupid_inject_lock use in
# __hdd_mon_open before globals were declared. Replace with helper call.
broken = """\t\tmutex_lock(&g_cupid_inject_lock);
\t\tg_cupid_inject_mon_adapter = adapter;
\t\tmutex_unlock(&g_cupid_inject_lock);
\t\thdd_err_rl("cupid_inject: monitor up (mon_inject_enable=%d) mon_vdev=%u; write mon_inject_enable=1 to schedule",
\t\t\t   cupid_mon_inject_enable ? 1 : 0, adapter->vdev_id);"""
fixed = """\t\tcupid_mon_record_adapter(adapter);
\t\thdd_err_rl("cupid_inject: monitor up (ex18a_hdd=%d) mon_vdev=%u; 方案C default helper route active",
\t\t\t   cupid_mon_inject_enable ? 1 : 0, adapter->vdev_id);"""
if broken in src and "cupid_mon_record_adapter(adapter);" not in src.split("static int __hdd_mon_open")[1][:1200]:
    src = src.replace(broken, fixed, 1)
    print("OK: upgraded broken mon_open direct-mutex to cupid_mon_record_adapter()")
# also ensure record_adapter function exists when inject globals exist
if "static void cupid_mon_record_adapter(struct hdd_adapter *mon_adapter)" not in src and "g_cupid_inject_mon_adapter" in src:
    rec_def = r"""
static void cupid_mon_record_adapter(struct hdd_adapter *mon_adapter)
{
	if (!mon_adapter)
		return;
	mutex_lock(&g_cupid_inject_lock);
	g_cupid_inject_mon_adapter = mon_adapter;
	mutex_unlock(&g_cupid_inject_lock);
}
"""
    anchor = "static void cupid_mon_clear_inject_adapter(void)"
    if anchor in src:
        src = src.replace(anchor, rec_def + anchor, 1)
        print("OK: inserted cupid_mon_record_adapter() definition")
    else:
        print("WARN: could not insert cupid_mon_record_adapter() definition")
# ensure forward decl exists
if "static void cupid_mon_record_adapter(struct hdd_adapter *mon_adapter);" not in src and "cupid_mon_forget_inject_adapter(void);" in src:
    src = src.replace(
        "static void cupid_mon_forget_inject_adapter(void);",
        "static void cupid_mon_forget_inject_adapter(void);\nstatic void cupid_mon_record_adapter(struct hdd_adapter *mon_adapter);",
        1)
    print("OK: inserted cupid_mon_record_adapter() forward decl")

if "cupid_mon_helper_stop();" not in src:
    stop_anchor = "\terrno = hdd_stop_no_trans(net_dev);"
    stop_replace = (
        "\t{\n"
        "\t\tstruct hdd_adapter *__mon_adp = WLAN_HDD_GET_PRIV_PTR(net_dev);\n"
        "\t\tif (__mon_adp && __mon_adp->device_mode == QDF_MONITOR_MODE) {\n"
        "\t\t\tcupid_mon_helper_stop();\n"
        "\t\t\tcupid_mon_clear_inject_adapter();\n"
        "\t\t}\n"
        "\t}\n\n"
        + stop_anchor
    )
    hdd_stop_sig = "static int hdd_stop(struct net_device *net_dev)"
    assert src.count(hdd_stop_sig) == 1, "hdd_stop_sig mismatch in wlan_hdd_main.c"
    src = src.replace(hdd_stop_sig,
                      "extern void cupid_mon_helper_stop(void);\n\n" + hdd_stop_sig, 1)
    assert src.count(stop_anchor) == 1, "stop_anchor mismatch in wlan_hdd_main.c"
    src = src.replace(stop_anchor, stop_replace, 1)
    print("OK: patched hdd_stop teardown hook in wlan_hdd_main.c")
elif "cupid_mon_clear_inject_adapter();" not in src:
    old_stop = """		if (__mon_adp && __mon_adp->device_mode == QDF_MONITOR_MODE)
			cupid_mon_helper_stop();"""
    new_stop = """		if (__mon_adp && __mon_adp->device_mode == QDF_MONITOR_MODE) {
			/* Disable inject routing/cancel async work first so no TX races teardown. */
			cupid_mon_clear_inject_adapter();
			cupid_mon_helper_stop();
		}"""
    if old_stop in src:
        # no extern needed: static definition is emitted earlier (ops_replacement)
        src = src.replace(old_stop, new_stop, 1)
        print("OK: upgraded hdd_stop to clear cupid inject adapter")
    else:
        print("WARN: could not upgrade hdd_stop inject clear hook")


# ex18a: best-effort SSR revival for hidden inject vdev.
# hdd_start_all_adapters() restarts monitor adapters after SSR but not our
# hidden inject STA adapter (it is not UP). Revive inject vdev when monitor
# restarts. Failure is non-fatal.
if "cupid_inject: SSR revive" not in src:
    ssr_old = """\t\tcase QDF_MONITOR_MODE:
\t\t\tif (wlan_hdd_is_session_type_monitor(
\t\t\t    adapter->device_mode) &&
\t\t\t    ucfg_pkt_capture_get_mode(hdd_ctx->psoc) !=
\t\t\t\t\t\tPACKET_CAPTURE_MODE_DISABLE) {
\t\t\t\tstruct hdd_adapter *sta_adapter;

\t\t\t\tsta_adapter = hdd_get_adapter(hdd_ctx,
\t\t\t\t\t\t\t      QDF_STA_MODE);
\t\t\t\tif (!sta_adapter) {
\t\t\t\t\thdd_err("No station interface found");
\t\t\t\t\treturn -EINVAL;
\t\t\t\t}

\t\t\t\thdd_map_monitor_interface_vdev(sta_adapter);
\t\t\t\tbreak;
\t\t\t}
\t\t\thdd_start_station_adapter(adapter);
\t\t\thdd_set_mon_rx_cb(adapter->dev);

\t\t\twlan_hdd_set_mon_chan(
\t\t\t\t\tadapter, adapter->mon_chan_freq,
\t\t\t\t\tadapter->mon_bandwidth);
\t\t\tbreak;"""
    ssr_new = """		case QDF_MONITOR_MODE:
			if (wlan_hdd_is_session_type_monitor(
			    adapter->device_mode) &&
			    ucfg_pkt_capture_get_mode(hdd_ctx->psoc) !=
						PACKET_CAPTURE_MODE_DISABLE) {
				struct hdd_adapter *sta_adapter;

				sta_adapter = hdd_get_adapter(hdd_ctx,
							      QDF_STA_MODE);
				if (!sta_adapter) {
					hdd_err("No station interface found");
					return -EINVAL;
				}

				hdd_map_monitor_interface_vdev(sta_adapter);
				/* ex18a: best-effort inject-vdev revival after SSR.
				 * FW state is gone after SSR; forget stale host cache and
				 * schedule async recreate. Old adapter may leak (SSR path)
				 * but avoids stale-vdev TX and avoids blocking.
				 */
				if (cupid_mon_inject_enable) {
					cupid_mon_forget_inject_adapter();
					cupid_mon_schedule_inject(adapter);
					hdd_err_rl("cupid_inject: SSR revive scheduled mon_vdev=%u",
						   adapter->vdev_id);
				}
				/* 方案C helper: FW state gone after SSR; destroy stale helper
				 * WMI vdev state. It will be recreated on next TX.
				 * Unconditional call is safe (checks initialized internally).
				 */
				cupid_mon_helper_stop();
				break;
			}
			hdd_start_station_adapter(adapter);
			hdd_set_mon_rx_cb(adapter->dev);

			wlan_hdd_set_mon_chan(
					adapter, adapter->mon_chan_freq,
					adapter->mon_bandwidth);
			/* ex18a: best-effort inject-vdev revival after SSR.
			 * FW state is gone after SSR; forget stale host cache and
			 * schedule async recreate. Old adapter may leak (SSR path)
			 * but avoids stale-vdev TX and avoids blocking.
			 */
			if (cupid_mon_inject_enable) {
				cupid_mon_forget_inject_adapter();
				cupid_mon_schedule_inject(adapter);
				hdd_err_rl("cupid_inject: SSR revive scheduled mon_vdev=%u",
					   adapter->vdev_id);
			}
			/* 方案C helper: FW state gone after SSR; destroy stale helper
			 * WMI vdev state. It will be recreated on next TX.
			 * Unconditional call is safe (checks initialized internally).
			 */
			cupid_mon_helper_stop();
			break;"""
    if ssr_old in src:
        src = src.replace(ssr_old, ssr_new, 1)
        print("OK: patched hdd_start_all_adapters monitor SSR revive hook")
    else:
        # Fallback: inject after hdd_set_mon_rx_cb + set_mon_chan block by smaller anchor.
        ssr_old2 = """			hdd_start_station_adapter(adapter);
			hdd_set_mon_rx_cb(adapter->dev);

			wlan_hdd_set_mon_chan(
					adapter, adapter->mon_chan_freq,
					adapter->mon_bandwidth);
			break;"""
        ssr_new2 = """			hdd_start_station_adapter(adapter);
			hdd_set_mon_rx_cb(adapter->dev);

			wlan_hdd_set_mon_chan(
					adapter, adapter->mon_chan_freq,
					adapter->mon_bandwidth);
			/* ex18a: best-effort inject-vdev revival after SSR.
			 * FW state is gone after SSR; forget stale host cache and
			 * schedule async recreate. Old adapter may leak (SSR path).
			 */
			if (cupid_mon_inject_enable) {
				cupid_mon_forget_inject_adapter();
				cupid_mon_schedule_inject(adapter);
				hdd_err_rl("cupid_inject: SSR revive scheduled mon_vdev=%u",
					   adapter->vdev_id);
			}
			break;"""
        if ssr_old2 in src:
            src = src.replace(ssr_old2, ssr_new2, 1)
            print("OK: patched hdd_start_all_adapters monitor SSR revive hook (fallback anchor)")
        else:
            print("WARN: could not patch hdd_start_all_adapters SSR revive hook (anchor not found)")
hdd_path.write_text(src)

# ---------------------------------------------------------------------------
# 1b. Patch target_if_vdev_mgr_rx_ops.c (fw-only vdev response waiter)
# ---------------------------------------------------------------------------
cmn_root = hdd_path.parents[4] / "qca-wifi-host-cmn"
tgt_if_dir = cmn_root / "target_if/mlme/vdev_mgr"
tgt_if_rx_path = tgt_if_dir / "src/target_if_vdev_mgr_rx_ops.c"
tgt_if_rx_hdr = tgt_if_dir / "inc/target_if_vdev_mgr_rx_ops.h"

if not tgt_if_rx_path.exists() or not tgt_if_rx_hdr.exists():
    print("WARN: target_if_vdev_mgr_rx_ops files not found, skipping fw-only waiter layer")
else:
    tgt_src = tgt_if_rx_path.read_text()
    tgt_hdr = tgt_if_rx_hdr.read_text()

    if "target_if_vdev_mgr_fw_only_rsp_prepare" not in tgt_src:
        # Include additions
        inc_anchor = "#include <target_if_psoc_wake_lock.h>"
        inc_add = (
            inc_anchor + "\n"
            "#include <qdf_threads.h>\n"
            "#include <wlan_objmgr_psoc_obj.h>\n"
            "#include <wlan_objmgr_vdev_obj.h>\n"
        )
        assert tgt_src.count(inc_anchor) == 1, "target_if include anchor mismatch"
        tgt_src = tgt_src.replace(inc_anchor, inc_add, 1)

        # State array + functions: insert before handle_recovery
        state_anchor = "static inline\nvoid target_if_vdev_mgr_handle_recovery(struct wlan_objmgr_psoc *psoc,"
        assert tgt_src.count(state_anchor) == 1, "handle_recovery anchor mismatch"
        state_code = """#define WLAN_FW_ONLY_VDEV_MAX 64
struct target_if_fw_only_rsp {
	qdf_atomic_t expected;
	qdf_atomic_t completed;
	qdf_atomic_t result;
};
static struct target_if_fw_only_rsp target_if_fw_only_rsp[WLAN_FW_ONLY_VDEV_MAX];

static inline bool target_if_vdev_mgr_is_firmware_only_vdev(
	struct wlan_objmgr_psoc *psoc, uint8_t vdev_id,
	struct vdev_response_timer *vdev_rsp, uint32_t rsp_bit)
{
	struct wlan_objmgr_vdev *vdev;

	if (!psoc || vdev_id >= WLAN_FW_ONLY_VDEV_MAX)
		return false;
	if (vdev_rsp && qdf_atomic_test_bit(rsp_bit, &vdev_rsp->rsp_status))
		return false;
	vdev = wlan_objmgr_get_vdev_by_id_from_psoc(psoc, vdev_id,
						    WLAN_VDEV_TARGET_IF_ID);
	if (vdev) {
		wlan_objmgr_vdev_release_ref(vdev, WLAN_VDEV_TARGET_IF_ID);
		return false;
	}
	return qdf_atomic_read(&target_if_fw_only_rsp[vdev_id].expected) != 0;
}

QDF_STATUS target_if_vdev_mgr_fw_only_rsp_prepare(uint8_t vdev_id, uint32_t rsp_bit)
{
	if (vdev_id >= WLAN_FW_ONLY_VDEV_MAX)
		return QDF_STATUS_E_INVAL;
	qdf_atomic_set(&target_if_fw_only_rsp[vdev_id].completed, 0);
	qdf_atomic_set(&target_if_fw_only_rsp[vdev_id].result, 0);
	qdf_atomic_set_bit(rsp_bit, &target_if_fw_only_rsp[vdev_id].expected);
	return QDF_STATUS_SUCCESS;
}

void target_if_vdev_mgr_fw_only_rsp_cancel(uint8_t vdev_id, uint32_t rsp_bit)
{
	if (vdev_id >= WLAN_FW_ONLY_VDEV_MAX)
		return;
	qdf_atomic_clear_bit(rsp_bit, &target_if_fw_only_rsp[vdev_id].expected);
}

void target_if_vdev_mgr_fw_only_rsp_complete(uint8_t vdev_id, uint32_t rsp_bit,
					    QDF_STATUS status)
{
	if (vdev_id >= WLAN_FW_ONLY_VDEV_MAX)
		return;
	qdf_atomic_clear_bit(rsp_bit, &target_if_fw_only_rsp[vdev_id].expected);
	qdf_atomic_set(&target_if_fw_only_rsp[vdev_id].result,
		       QDF_IS_STATUS_ERROR(status) ? 1 : 0);
	qdf_atomic_set(&target_if_fw_only_rsp[vdev_id].completed, 1);
}

QDF_STATUS target_if_vdev_mgr_fw_only_rsp_wait(uint8_t vdev_id, uint32_t rsp_bit,
					      uint32_t timeout_ms)
{
	uint32_t waited = 0;
	(void)rsp_bit;
	if (vdev_id >= WLAN_FW_ONLY_VDEV_MAX)
		return QDF_STATUS_E_INVAL;
	while (waited < timeout_ms) {
		if (qdf_atomic_read(&target_if_fw_only_rsp[vdev_id].completed))
			break;
		qdf_sleep(5);
		waited += 5;
	}
	if (!qdf_atomic_read(&target_if_fw_only_rsp[vdev_id].completed))
		return QDF_STATUS_E_TIMEOUT;
	if (qdf_atomic_read(&target_if_fw_only_rsp[vdev_id].result))
		return QDF_STATUS_E_FAILURE;
	return QDF_STATUS_SUCCESS;
}

"""
        tgt_src = tgt_src.replace(state_anchor, state_code + state_anchor, 1)

        # start handler hook
        start_anchor = (
            "\tvdev_rsp = rx_ops->psoc_get_vdev_response_timer_info(psoc, vdev_id);\n"
            "\tif (!vdev_rsp) {\n"
            "\t\tmlme_err(\"vdev response timer is null VDEV_%d PSOC_%d\",\n"
            "\t\t\t vdev_id, wlan_psoc_get_id(psoc));\n"
            "\t\treturn -EINVAL;\n"
            "\t}\n\n"
            "\tif (vdev_start_resp.resp_type == WMI_HOST_VDEV_RESTART_RESP_EVENT)"
        )
        start_hook = (
            "\tvdev_rsp = rx_ops->psoc_get_vdev_response_timer_info(psoc, vdev_id);\n"
            "\tif (!vdev_rsp) {\n"
            "\t\tmlme_err(\"vdev response timer is null VDEV_%d PSOC_%d\",\n"
            "\t\t\t vdev_id, wlan_psoc_get_id(psoc));\n"
            "\t\treturn -EINVAL;\n"
            "\t}\n\n"
            "\tif (target_if_vdev_mgr_is_firmware_only_vdev(\n"
            "\t\t\tpsoc, vdev_id, vdev_rsp,\n"
            "\t\t\tvdev_start_resp.resp_type ==\n"
            "\t\t\tWMI_HOST_VDEV_RESTART_RESP_EVENT ?\n"
            "\t\t\tRESTART_RESPONSE_BIT : START_RESPONSE_BIT)) {\n"
            "\t\ttarget_if_vdev_mgr_fw_only_rsp_complete(\n"
            "\t\t\tvdev_id,\n"
            "\t\t\tvdev_start_resp.resp_type ==\n"
            "\t\t\tWMI_HOST_VDEV_RESTART_RESP_EVENT ?\n"
            "\t\t\tRESTART_RESPONSE_BIT : START_RESPONSE_BIT,\n"
            "\t\t\tvdev_start_resp.status ? QDF_STATUS_E_FAILURE :\n"
            "\t\t\tQDF_STATUS_SUCCESS);\n"
            "\t\tmlme_debug(\"Ignoring start response for firmware-only VDEV_%u\",\n"
            "\t\t\t   vdev_id);\n"
            "\t\treturn 0;\n"
            "\t}\n\n"
            "\tif (vdev_start_resp.resp_type == WMI_HOST_VDEV_RESTART_RESP_EVENT)"
        )
        assert tgt_src.count(start_anchor) == 1, "start handler anchor mismatch"
        tgt_src = tgt_src.replace(start_anchor, start_hook, 1)

        # stop handler hook
        stop_anchor = (
            "\tstatus = target_if_vdev_mgr_rsp_timer_stop(psoc, vdev_rsp,\n"
            "\t\t\t\t\t\t   STOP_RESPONSE_BIT);"
        )
        stop_hook = (
            "\tif (target_if_vdev_mgr_is_firmware_only_vdev(\n"
            "\t\t\tpsoc, vdev_id, vdev_rsp, STOP_RESPONSE_BIT)) {\n"
            "\t\ttarget_if_vdev_mgr_fw_only_rsp_complete(vdev_id,\n"
            "\t\t\t\t\t\t\t STOP_RESPONSE_BIT,\n"
            "\t\t\t\t\t\t\t QDF_STATUS_SUCCESS);\n"
            "\t\tmlme_debug(\"Ignoring stop response for firmware-only VDEV_%u\",\n"
            "\t\t\t   vdev_id);\n"
            "\t\treturn 0;\n"
            "\t}\n"
            "\tstatus = target_if_vdev_mgr_rsp_timer_stop(psoc, vdev_rsp,\n"
            "\t\t\t\t\t\t   STOP_RESPONSE_BIT);"
        )
        assert tgt_src.count(stop_anchor) == 1, "stop handler anchor mismatch"
        tgt_src = tgt_src.replace(stop_anchor, stop_hook, 1)

        # delete handler hook
        del_anchor = (
            "\tstatus = target_if_vdev_mgr_rsp_timer_stop(\n"
            "\t\t\t\t\t\tpsoc, vdev_rsp,\n"
            "\t\t\t\t\t\tDELETE_RESPONSE_BIT);"
        )
        del_hook = (
            "\tif (target_if_vdev_mgr_is_firmware_only_vdev(\n"
            "\t\t\tpsoc, vdev_del_resp.vdev_id, vdev_rsp,\n"
            "\t\t\tDELETE_RESPONSE_BIT)) {\n"
            "\t\ttarget_if_vdev_mgr_fw_only_rsp_complete(\n"
            "\t\t\tvdev_del_resp.vdev_id, DELETE_RESPONSE_BIT,\n"
            "\t\t\tQDF_STATUS_SUCCESS);\n"
            "\t\tmlme_debug(\"Ignoring delete response for firmware-only VDEV_%u\",\n"
            "\t\t\t   vdev_del_resp.vdev_id);\n"
            "\t\treturn 0;\n"
            "\t}\n"
            "\tstatus = target_if_vdev_mgr_rsp_timer_stop(\n"
            "\t\t\t\t\t\tpsoc, vdev_rsp,\n"
            "\t\t\t\t\t\tDELETE_RESPONSE_BIT);"
        )
        assert tgt_src.count(del_anchor) == 1, "delete handler anchor mismatch"
        tgt_src = tgt_src.replace(del_anchor, del_hook, 1)

        # init loop in event register
        reg_anchor = (
            "QDF_STATUS target_if_vdev_mgr_wmi_event_register(\n"
            "\t\t\t\tstruct wlan_objmgr_psoc *psoc)\n"
            "{\n"
            "\tQDF_STATUS retval = QDF_STATUS_SUCCESS;\n"
            "\tstruct wmi_unified *wmi_handle;\n"
        )
        assert tgt_src.count(reg_anchor) == 1, "event register anchor mismatch"
        reg_init = (
            reg_anchor +
            "\tuint8_t i;\n"
            "\tfor (i = 0; i < WLAN_FW_ONLY_VDEV_MAX; i++) {\n"
            "\t\tqdf_atomic_init(&target_if_fw_only_rsp[i].expected);\n"
            "\t\tqdf_atomic_init(&target_if_fw_only_rsp[i].completed);\n"
            "\t\tqdf_atomic_init(&target_if_fw_only_rsp[i].result);\n"
            "\t}\n"
        )
        tgt_src = tgt_src.replace(reg_anchor, reg_init, 1)

        tgt_if_rx_path.write_text(tgt_src)
        print("OK: patched target_if_vdev_mgr_rx_ops.c (fw-only waiter)")

    # Header
    if "target_if_vdev_mgr_fw_only_rsp_prepare" not in tgt_hdr:
        hdr_anchor = "#endif /* __TARGET_IF_VDEV_MGR_RX_OPS_H__ */"
        assert tgt_hdr.count(hdr_anchor) == 1, "header endif anchor mismatch"
        hdr_proto = (
            "#include <wlan_vdev_mgr_tgt_if_rx_defs.h>\n\n"
            "QDF_STATUS target_if_vdev_mgr_fw_only_rsp_prepare(uint8_t vdev_id,\n"
            "\t\t\t\t\t\t\t   uint32_t rsp_bit);\n"
            "void target_if_vdev_mgr_fw_only_rsp_cancel(uint8_t vdev_id,\n"
            "\t\t\t\t\t\t      uint32_t rsp_bit);\n"
            "void target_if_vdev_mgr_fw_only_rsp_complete(uint8_t vdev_id,\n"
            "\t\t\t\t\t\t     uint32_t rsp_bit,\n"
            "\t\t\t\t\t\t     QDF_STATUS status);\n"
            "QDF_STATUS target_if_vdev_mgr_fw_only_rsp_wait(uint8_t vdev_id,\n"
            "\t\t\t\t\t\t      uint32_t rsp_bit,\n"
            "\t\t\t\t\t\t      uint32_t timeout_ms);\n\n"
        )
        tgt_hdr = tgt_hdr.replace(hdr_anchor, hdr_proto + hdr_anchor, 1)
        tgt_if_rx_hdr.write_text(tgt_hdr)
        print("OK: patched target_if_vdev_mgr_rx_ops.h (fw-only prototypes)")
    else:
        print("INFO: target_if fw-only waiter already present")

# ---------------------------------------------------------------------------
# 2. Patch wma_data.c 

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
#define CUPID_MON_HELPER_RSP_TIMEOUT_MS 2000U
#define CUPID_MON_SLOT_COUNT     32U

static int cupid_mon_helper_enable_set(const char *val, const struct kernel_param *kp)
{
	int v = 0;
	bool old = mon_helper_enable;
	if (kstrtoint(val, 0, &v) || (v != 0 && v != 1))
		return -EINVAL;
	if (v == (int)mon_helper_enable)
		return 0;
	mon_helper_enable = !!v;
	if (old && !mon_helper_enable) {
		/* Route switched off: destroy any live helper vdev. */
		cupid_mon_helper_stop();
	}
	return 0;
}
static const struct kernel_param_ops cupid_mon_helper_enable_ops = {
	.set = cupid_mon_helper_enable_set,
	.get = param_get_bool,
};
static bool mon_helper_enable = false;
module_param_cb(mon_helper_enable, &cupid_mon_helper_enable_ops,
		&mon_helper_enable, 0644);
MODULE_PARM_DESC(mon_helper_enable,
		 "Route peerless monitor TX via hidden WMI-only helper vdev (1=on, 0=direct). "
		 "Default ON (v68): no HDD adapter, no orphan cupidinj0, "
		 "safe for con_mode 4->0. Uses WMI mgmt + INCORRECT_KEY for deauth. "
		 "Switching 1->0 destroys the live helper vdev.");

static uint mon_helper_vdev_type = 2; /* 3=AP (OP9P default), 2=STA (Loukious) */
module_param(mon_helper_vdev_type, uint, 0644);
MODULE_PARM_DESC(mon_helper_vdev_type,
		 "Hidden helper vdev type when mon_helper_enable=1: 3=AP(default, OP9P), 2=STA.");

static bool mon_direct_dp = false;
module_param(mon_direct_dp, bool, 0644);
MODULE_PARM_DESC(mon_direct_dp,
		 "When helper enabled: 1=Pure DP, 0=WMI mgmt. "
		 "When helper disabled: 0=mgmt descriptor/WMI path (default, safe no-crash), 1=DP-direct debug.");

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
	int last_status;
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
		"ready=%u helper_vdev=%u mon_vdev=%u freq=%u stopping=%u st=%d "
		"dp_sub=%lld dp_fail=%lld dp_rel=%lld "
		"wmi_sub=%lld wmi_ok=%lld wmi_err=%lld\n",
		READ_ONCE(g_cupid_mon.created),
		READ_ONCE(g_cupid_mon.vdev_id),
		READ_ONCE(g_cupid_mon.owner_mon_vdev_id),
		READ_ONCE(g_cupid_mon.chanfreq),
		READ_ONCE(g_cupid_mon.stopping),
		READ_ONCE(g_cupid_mon.last_status),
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
		g_cupid_mon.fw_peer_created = false;
		g_cupid_mon.wmi_started = false;
		g_cupid_mon.chanfreq = 0;
		g_cupid_mon.last_status = -1;
		return;
	}

	/* Reverse of create: self-peer delete -> stop (wait) -> delete (wait). */
	if (g_cupid_mon.fw_peer_created) {
		wmi_unified_peer_delete_send(wma->wmi_handle,
					     g_cupid_mon.mac_addr,
					     g_cupid_mon.vdev_id);
		g_cupid_mon.fw_peer_created = false;
		msleep(20);
	}
	if (g_cupid_mon.wmi_started) {
		if (wmi_is_blocked(wma->wmi_handle)) {
			wma_err("mon_helper: destroy: wmi blocked, skip stop");
		} else {
			QDF_STATUS __st = target_if_vdev_mgr_fw_only_rsp_prepare(
				g_cupid_mon.vdev_id, STOP_RESPONSE_BIT);
			if (QDF_IS_STATUS_SUCCESS(__st)) {
				if (QDF_IS_STATUS_ERROR(
					wmi_unified_vdev_stop_send(
						wma->wmi_handle,
						g_cupid_mon.vdev_id)))
					target_if_vdev_mgr_fw_only_rsp_cancel(
						g_cupid_mon.vdev_id,
						STOP_RESPONSE_BIT);
				else
					target_if_vdev_mgr_fw_only_rsp_wait(
						g_cupid_mon.vdev_id,
						STOP_RESPONSE_BIT,
						CUPID_MON_HELPER_RSP_TIMEOUT_MS);
			} else {
				wmi_unified_vdev_stop_send(wma->wmi_handle,
							   g_cupid_mon.vdev_id);
				msleep(30);
			}
		}
		g_cupid_mon.wmi_started = false;
	}
	if (g_cupid_mon.wmi_created) {
		if (!wmi_is_blocked(wma->wmi_handle)) {
			QDF_STATUS __st = target_if_vdev_mgr_fw_only_rsp_prepare(
				g_cupid_mon.vdev_id, DELETE_RESPONSE_BIT);
			if (QDF_IS_STATUS_SUCCESS(__st)) {
				if (QDF_IS_STATUS_ERROR(
					wmi_unified_vdev_delete_send(
						wma->wmi_handle,
						g_cupid_mon.vdev_id)))
					target_if_vdev_mgr_fw_only_rsp_cancel(
						g_cupid_mon.vdev_id,
						DELETE_RESPONSE_BIT);
				else
					target_if_vdev_mgr_fw_only_rsp_wait(
						g_cupid_mon.vdev_id,
						DELETE_RESPONSE_BIT,
						CUPID_MON_HELPER_RSP_TIMEOUT_MS);
			} else {
				wmi_unified_vdev_delete_send(wma->wmi_handle,
							     g_cupid_mon.vdev_id);
				msleep(30);
			}
		} else {
			wma_err("mon_helper: destroy: wmi blocked, skip delete");
		}
		g_cupid_mon.wmi_created = false;
		msleep(30);
	}
	if (g_cupid_mon.created)
		wma_err("mon_helper: destroyed helper vdev=%u (mon=%u)",
			g_cupid_mon.vdev_id, g_cupid_mon.owner_mon_vdev_id);
	g_cupid_mon.created = false;
	g_cupid_mon.chanfreq = 0;
	g_cupid_mon.last_status = 0;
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
	struct peer_create_params peer = {0};
	struct wlan_objmgr_vdev *mon_vdev;
	uint8_t *mon_mac;
	int i, max_id;
	QDF_STATUS status;

	if (!wma || !wma->wmi_handle || !chanfreq)
		return QDF_STATUS_E_INVAL;
	if (mon_vdev_id >= wma->max_bssid)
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
	mon_mac = wlan_vdev_mlme_get_macaddr(mon_vdev);
	if (!mon_mac)
		return QDF_STATUS_E_INVAL;

	/* Force STA type: AP type crashes FW (no beacon template). */
	if (mon_helper_vdev_type != 2)
		wma_warn("mon_helper: AP type crashes FW, forcing STA type");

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
	g_cupid_mon.mac_addr[0] = (g_cupid_mon.mac_addr[0] & ~0x01) | 0x02;
	g_cupid_mon.owner_mon_vdev_id = mon_vdev_id;

	/* 1. VDEV_CREATE STA (no DP attach, no encap) */
	create.vdev_id = g_cupid_mon.vdev_id;
	create.type = WMI_VDEV_TYPE_STA;
	create.nss_2g = 1;
	create.nss_5g = 1;
	create.pdev_id = 0;
	wma_err("mon_helper: creating helper type=%u vdev=%u mon=%u freq=%u",
		create.type, g_cupid_mon.vdev_id, mon_vdev_id, chanfreq);
	status = wmi_unified_vdev_create_send(wma->wmi_handle,
					      g_cupid_mon.mac_addr, &create);
	if (QDF_IS_STATUS_ERROR(status))
		goto fail;
	g_cupid_mon.wmi_created = true;
	qdf_sleep(15);

	/* 2. VDEV_START minimal params + response wait */
	start.vdev_id = g_cupid_mon.vdev_id;
	start.channel.mhz = chanfreq;
	start.channel.cfreq1 = chanfreq;
	start.channel.cfreq2 = 0;
	start.channel.phy_mode = (chanfreq < 4000) ? WMI_HOST_MODE_11G : WMI_HOST_MODE_11A;
	start.channel.maxregpower = 20;
	start.channel.maxpower = 20;
	start.beacon_interval = 0;
	start.dtim_period = 0;
	status = target_if_vdev_mgr_fw_only_rsp_prepare(g_cupid_mon.vdev_id,
						       START_RESPONSE_BIT);
	if (QDF_IS_STATUS_ERROR(status))
		goto fail;
	status = wmi_unified_vdev_start_send(wma->wmi_handle, &start);
	if (QDF_IS_STATUS_ERROR(status)) {
		target_if_vdev_mgr_fw_only_rsp_cancel(g_cupid_mon.vdev_id,
						      START_RESPONSE_BIT);
		goto fail;
	}
	status = target_if_vdev_mgr_fw_only_rsp_wait(g_cupid_mon.vdev_id,
						     START_RESPONSE_BIT,
						     CUPID_MON_HELPER_RSP_TIMEOUT_MS);
	if (QDF_IS_STATUS_ERROR(status)) {
		wma_err("mon_helper: vdev start rsp fail vdev=%u freq=%u st=%d",
			g_cupid_mon.vdev_id, chanfreq, status);
		goto fail;
	}
	g_cupid_mon.wmi_started = true;

	/* 3. Self peer create (no DP peer attach) */
	peer.peer_addr = g_cupid_mon.mac_addr;
	peer.peer_type = WMI_PEER_TYPE_DEFAULT;
	peer.vdev_id = g_cupid_mon.vdev_id;
	status = wmi_unified_peer_create_send(wma->wmi_handle, &peer);
	if (QDF_IS_STATUS_ERROR(status))
		goto fail;
	g_cupid_mon.fw_peer_created = true;
	qdf_sleep(30);

	/* NO VDEV_UP: STA without BSS peer asserts in FW. */
	g_cupid_mon.chanfreq = chanfreq;
	g_cupid_mon.created = true;
	g_cupid_mon.wma = wma;
	g_cupid_mon.last_status = 0;
	wma_err("mon_helper: READY helper_vdev=%u mon_vdev=%u freq=%u mac="
		QDF_MAC_ADDR_FMT,
		g_cupid_mon.vdev_id, mon_vdev_id, chanfreq,
		QDF_MAC_ADDR_REF(g_cupid_mon.mac_addr));
	return QDF_STATUS_SUCCESS;

fail:
	g_cupid_mon.last_status = status;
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

		if (!wma || !wma->wmi_handle || !mon_helper_enable) {
			/* only run when explicitly enabled */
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

		spin_lock_irqsave(&g_cupid_mon.lock, flags);
		if (slot->nbuf) {
			qdf_nbuf_free(slot->nbuf);
			slot->nbuf = NULL;
		}
		slot->nbuf = nbuf;
		slot->desc_id = desc_id;
		spin_unlock_irqrestore(&g_cupid_mon.lock, flags);

		params.tx_frame = nbuf;
		params.frm_len = (uint16_t)qdf_nbuf_len(nbuf);
		params.vdev_id = g_cupid_mon.vdev_id;
		params.chanfreq = (uint16_t)chanfreq;
		params.desc_id = desc_id;
		params.pdata = qdf_nbuf_data(nbuf);
		params.qdf_ctx = cds_get_context(QDF_MODULE_ID_QDF_DEVICE);
		params.tx_type = GENERIC_NODOWLOAD_ACK_COMP_INDEX;
		params.tx_flags = 0;

		/* 方案C: 6490 FW needs MGMT_TX_USE_INCORRECT_KEY for deauth/disassoc
		 * on no-peer helper STA vdev, else TX_COMP status=1 (DISCARD).
		 * Directed deauth/disassoc is also rejected on this no-peer vdev;
		 * rewrite RA(addr1) to broadcast for Stryker/aireplay compat.
		 */
		{
			uint8_t *__fc = (uint8_t *)qdf_nbuf_data(nbuf);
			uint16_t __fl = params.frm_len;
			if (__fc && __fl >= 2 && (__fc[0] == 0xc0 || __fc[0] == 0xa0)) {
				params.tx_flags |= MGMT_TX_USE_INCORRECT_KEY;
				if (__fl >= 10 && !(__fc[4] == 0xff && __fc[5] == 0xff &&
				    __fc[6] == 0xff && __fc[7] == 0xff &&
				    __fc[8] == 0xff && __fc[9] == 0xff)) {
					wma_err_rl("mon_helper: rewrite directed deauth/disassoc to broadcast");
					__fc[4] = 0xff; __fc[5] = 0xff; __fc[6] = 0xff;
					__fc[7] = 0xff; __fc[8] = 0xff; __fc[9] = 0xff;
				}
			}
		}

		if (!params.qdf_ctx) {
			status = QDF_STATUS_E_INVAL;
		} else {
			/* WMI-only helper has no objmgr vdev; use 2-arg WMI layer send. */
			status = wmi_mgmt_unified_cmd_send(wma->wmi_handle, &params);
		}
		if (QDF_IS_STATUS_ERROR(status)) {
			spin_lock_irqsave(&g_cupid_mon.lock, flags);
			if (slot->nbuf == nbuf && slot->desc_id == desc_id) {
				slot->nbuf = NULL;
				slot->desc_id = 0;
			}
			spin_unlock_irqrestore(&g_cupid_mon.lock, flags);
			wma_err_rl("mon_helper: WMI_FAIL=%d vdev=%u freq=%u",
				   status, params.vdev_id, chanfreq);
			qdf_nbuf_free(nbuf);
		} else {
			atomic64_inc(&g_cupid_mon.wmi_submitted);
			wma_err_rl("mon_helper: TX_SUB desc=0x%x vdev=%u freq=%u len=%u flags=0x%x sub=%lld",
				   desc_id, params.vdev_id, chanfreq,
				   params.frm_len, (unsigned)params.tx_flags,
				   atomic64_read(&g_cupid_mon.wmi_submitted));
		}
	}
	mutex_unlock(&g_cupid_mon.helper_lock);
}

static QDF_STATUS cupid_mon_helper_enqueue(tp_wma_handle wma,
					   uint8_t mon_vdev_id,
					   uint32_t chanfreq,
					   qdf_nbuf_t nbuf)
{
	/* v69: NO helper vdev. Return E_BUSY so caller falls through to
	 * direct monitor vdev WMI mgmt TX path. */
	(void)wma;
	(void)mon_vdev_id;
	(void)chanfreq;
	(void)nbuf;
	return QDF_STATUS_E_BUSY;
}/* WMI-layer mgmt tx (2-arg) is declared by wmi_unified_api.h; keep a
 * fallback prototype only if needed by the include graph. */

/* Probe: write 1 to trigger one ensure() without sending frames. */
static int cupid_mon_helper_probe_set(const char *val, const struct kernel_param *kp)
{
	int v = 0, i;
	tp_wma_handle wma;
	uint8_t mon_vdev = 0xFF;
	uint32_t freq = 0;
	QDF_STATUS status;

	if (kstrtoint(val, 0, &v) || v != 1)
		return -EINVAL;

	wma = cds_get_context(QDF_MODULE_ID_WMA);
	if (!wma || !wma->wmi_handle) {
		wma_err("mon_helper: probe: no WMA context");
		return -EIO;
	}

	if (!READ_ONCE(g_cupid_mon.initialized)) {
		spin_lock_init(&g_cupid_mon.lock);
		mutex_init(&g_cupid_mon.helper_lock);
		qdf_nbuf_queue_init(&g_cupid_mon.pending);
		INIT_WORK(&g_cupid_mon.work, cupid_mon_helper_work);
		WRITE_ONCE(g_cupid_mon.initialized, true);
	}

	for (i = 0; i < wma->max_bssid; i++) {
		if (wma->interfaces[i].vdev &&
		    wma->interfaces[i].type == WMI_VDEV_TYPE_MONITOR) {
			mon_vdev = (uint8_t)i;
			freq = wma->interfaces[i].ch_freq;
			break;
		}
	}
	if (mon_vdev == 0xFF) {
		wma_err("mon_helper: probe: no monitor vdev (enter con_mode=4 first)");
		return -ENODEV;
	}
	if (!freq)
		freq = 2437;

	mutex_lock(&g_cupid_mon.helper_lock);
	status = cupid_mon_helper_ensure(wma, mon_vdev, freq);
	mutex_unlock(&g_cupid_mon.helper_lock);
	wma_err("mon_helper: probe ensure st=%d vdev=%u freq=%u ready=%u",
		status, mon_vdev, freq, g_cupid_mon.created);
	return 0;
}

static const struct kernel_param_ops cupid_mon_helper_probe_ops = {
	.set = cupid_mon_helper_probe_set,
	.get = NULL,
};
module_param_cb(mon_helper_probe, &cupid_mon_helper_probe_ops, NULL, 0200);
MODULE_PARM_DESC(mon_helper_probe,
		 "Probe helper vdev creation: write 1 to trigger ensure() once. "
		 "Check dmesg for READY/ENSURE_FAIL and mon_stats ready/st.");

bool cupid_mon_helper_route_active(void);
bool cupid_mon_helper_route_active(void)
{
	return mon_helper_enable;
}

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
        "\t\t/* 方案C default: hidden WMI-only helper vdev path.\n"
        "\t\t * No HDD adapter/netdev, no orphan cupidinj0, no con_mode 4->0 reboot.\n"
        "\t\t * FW state is cleaned by PSOC idle shutdown / helper destroy.\n"
        "\t\t */\n"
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
        "\t\t/* Debug-only: DP-direct TX on monitor vdev (no helper vdev).\n"
        "\t\t * Known: driver may accept frames but OTA effect is unproven.\n"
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
        "\t\t\t/* Bypass mgmt-txrx download-comp machinery. */\n"
        "\t\t\twma_handle->tx_frm_download_comp_cb = NULL;\n"
        "\t\t\twma_handle->umac_data_ota_ack_cb = NULL;\n"
        "\t\t\tdownld_comp_required = false;\n"
        "\t\t\tstatus = QDF_STATUS_SUCCESS;\n"
        "\t\t}\n"
        "\t} else {\n"
        "\t\t/* Default safe path (NO helper vdev creation, NO NULL peer).\n"
        "\t\t * NEVER pass NULL peer to wlan_mgmt_txrx_mgmt_frame_tx(): it\n"
        "\t\t * returns E_INVAL (\"peer passed is NULL\") and drops the frame.\n"
        "\t\t *\n"
        "\t\t * ex18a route: monitor mgmt TX may be dropped by FW on monitor vdev.\n"
        "\t\t * HDD creates a hidden STA inject vdev (driver-native path) and\n"
        "\t\t * exports g_cupid_inject_tx_vdev. Use it for peerless mgmt TX when\n"
        "\t\t * present. Keep monitor chanfreq (inject STA may have no chan).\n"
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
        "\t\t\tstruct wmi_mgmt_params wmi_p = {0};\n"
        "\t\t\tstruct cupid_mon_slot *slot;\n"
        "\t\t\tunsigned long flags;\n"
        "\t\t\tuint16_t desc_id;\n"
        "\t\t\tuint8_t tx_vdev_id = vdev_id;\n"
        "\t\t\tstruct wlan_objmgr_vdev *tx_vdev = iface->vdev;\n"
        "\t\t\textern uint8_t g_cupid_inject_tx_vdev;\n"
        "\n"
        "\t\t\t/* v69: NO hidden vdev. Use monitor vdev directly for TX. */\n"
        "\t\t\twma_err_rl(\"mon_tx: v69 direct monitor vdev=%u freq=%u\", vdev_id, mgmt_param.chanfreq);\n"
        "\n"
        "\t\t\tif (!READ_ONCE(g_cupid_mon.initialized)) {\n"
        "\t\t\t\tspin_lock_init(&g_cupid_mon.lock);\n"
        "\t\t\t\tmutex_init(&g_cupid_mon.helper_lock);\n"
        "\t\t\t\tqdf_nbuf_queue_init(&g_cupid_mon.pending);\n"
        "\t\t\t\tINIT_WORK(&g_cupid_mon.work, cupid_mon_helper_work);\n"
        "\t\t\t\tWRITE_ONCE(g_cupid_mon.initialized, true);\n"
        "\t\t\t}\n"
        "\t\t\tspin_lock_irqsave(&g_cupid_mon.lock, flags);\n"
        "\t\t\tdesc_id = CUPID_MON_DESC_TAG | ((++g_cupid_mon.seq) & CUPID_MON_DESC_SEQ_MASK);\n"
        "\t\t\tslot = &g_cupid_mon.slots[desc_id % CUPID_MON_SLOT_COUNT];\n"
        "\t\t\tif (slot->nbuf) { qdf_nbuf_free(slot->nbuf); slot->nbuf = NULL; }\n"
        "\t\t\tslot->nbuf = (qdf_nbuf_t)tx_frame;\n"
        "\t\t\tslot->desc_id = desc_id;\n"
        "\t\t\tg_cupid_mon.wma = wma_handle;\n"
        "\t\t\tspin_unlock_irqrestore(&g_cupid_mon.lock, flags);\n"
        "\n"
        "\t\t\twmi_p.tx_frame = tx_frame;\n"
        "\t\t\twmi_p.frm_len = (uint16_t)frmLen;\n"
        "\t\t\twmi_p.vdev_id = tx_vdev_id;\n"
        "\t\t\twmi_p.chanfreq = (uint16_t)mgmt_param.chanfreq;\n"
        "\t\t\twmi_p.desc_id = desc_id;\n"
        "\t\t\twmi_p.pdata = qdf_nbuf_data((qdf_nbuf_t)tx_frame);\n"
        "\t\t\twmi_p.qdf_ctx = cds_get_context(QDF_MODULE_ID_QDF_DEVICE);\n"
        "\t\t\twmi_p.tx_type = GENERIC_NODOWLOAD_ACK_COMP_INDEX;\n"
        "\t\t\t/* 6490/peach_v2 proven (oplus 0013/0008): deauth/disassoc need\n"
        "\t\t\t * MGMT_TX_USE_INCORRECT_KEY for FW to accept monitor/helper mgmt TX.\n"
        "\t\t\t * Without this flag FW returns TX_COMP status=1 (DISCARD).\n"
        "\t\t\t * Channel is dynamic (monitor chanfreq above), never hardcoded.\n"
        "\t\t\t *\n"
        "\t\t\t * Stryker/aireplay often send DIRECTED deauth (-c <STA>).\n"
        "\t\t\t * 6490 FW rejects unicast deauth on this no-peer inject STA vdev\n"
        "\t\t\t * (status=1). Broadcast deauth is proven to work and disconnects.\n"
        "\t\t\t * Rewrite unicast RA(addr1) to broadcast for deauth/disassoc only.\n"
        "\t\t\t */\n"
        "\t\t\t{\n"
        "\t\t\t\tuint8_t *__fc = (uint8_t *)qdf_nbuf_data((qdf_nbuf_t)tx_frame);\n"
        "\t\t\t\tif (__fc && frmLen >= 2 && (__fc[0] == 0xc0 || __fc[0] == 0xa0)) {\n"
        "\t\t\t\t\twmi_p.tx_flags |= MGMT_TX_USE_INCORRECT_KEY;\n"
        "\t\t\t\t\tif (frmLen >= 10 && !(__fc[4] == 0xff && __fc[5] == 0xff &&\n"
        "\t\t\t\t\t    __fc[6] == 0xff && __fc[7] == 0xff &&\n"
        "\t\t\t\t\t    __fc[8] == 0xff && __fc[9] == 0xff)) {\n"
        "\t\t\t\t\t\twma_err_rl(\"mon_tx: rewrite directed deauth/disassoc to broadcast (Stryker compat)\");\n"
        "\t\t\t\t\t\t__fc[4] = 0xff; __fc[5] = 0xff; __fc[6] = 0xff;\n"
        "\t\t\t\t\t\t__fc[7] = 0xff; __fc[8] = 0xff; __fc[9] = 0xff;\n"
        "\t\t\t\t\t}\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\t\t\tif (!wmi_p.qdf_ctx) {\n"
        "\t\t\t\tstatus = QDF_STATUS_E_INVAL;\n"
        "\t\t\t} else {\n"
        "\t\t\t\tstatus = wma_mgmt_unified_cmd_send(tx_vdev,\n"
        "\t\t\t\t\t\t\t   (qdf_nbuf_t)tx_frame,\n"
        "\t\t\t\t\t\t\t   desc_id, &wmi_p);\n"
        "\t\t\t}\n"
        "\t\t\tif (QDF_IS_STATUS_SUCCESS(status)) {\n"
        "\t\t\t\tatomic64_inc(&g_cupid_mon.wmi_submitted);\n"
        "\t\t\t\twma_handle->tx_frm_download_comp_cb = NULL;\n"
        "\t\t\t\twma_handle->umac_data_ota_ack_cb = NULL;\n"
        "\t\t\t\tdownld_comp_required = false;\n"
        "\t\t\t\twma_err_rl(\"mon_tx: WMI_SUB(nopeer) desc=0x%x mon_vdev=%u tx_vdev=%u freq=%u len=%u flags=0x%x sub=%lld\",\n"
        "\t\t\t\t\t   desc_id, vdev_id, tx_vdev_id, mgmt_param.chanfreq, frmLen,\n"
        "\t\t\t\t\t   (unsigned)wmi_p.tx_flags, atomic64_read(&g_cupid_mon.wmi_submitted));\n"
        "\t\t\t} else {\n"
        "\t\t\t\tspin_lock_irqsave(&g_cupid_mon.lock, flags);\n"
        "\t\t\t\tif (slot->nbuf == (qdf_nbuf_t)tx_frame && slot->desc_id == desc_id) {\n"
        "\t\t\t\t\tslot->nbuf = NULL; slot->desc_id = 0;\n"
        "\t\t\t\t}\n"
        "\t\t\t\tspin_unlock_irqrestore(&g_cupid_mon.lock, flags);\n"
        "\t\t\t\twma_err_rl(\"mon_tx: WMI_FAIL(nopeer) st=%d mon_vdev=%u tx_vdev=%u freq=%u len=%u\",\n"
        "\t\t\t\t\t   status, vdev_id, tx_vdev_id, mgmt_param.chanfreq, frmLen);\n"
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
    # Upgrade: add MGMT_TX_USE_INCORRECT_KEY for deauth/disassoc on nopeer WMI TX.
    # Proven on 6490/peach_v2 (oplus 0013): without this FW returns TX_COMP status=1.
    # Dynamic channel (monitor chanfreq) unchanged. Idempotent.
    if "wmi_p.tx_flags |= MGMT_TX_USE_INCORRECT_KEY;" not in wma_src and "mon_tx: WMI_SUB(nopeer)" in wma_src:
        old_tf = """			wmi_p.tx_type = GENERIC_NODOWLOAD_ACK_COMP_INDEX;
			if (!wmi_p.qdf_ctx) {
				status = QDF_STATUS_E_INVAL;
			} else {
				status = wma_mgmt_unified_cmd_send(tx_vdev,
								   (qdf_nbuf_t)tx_frame,
								   desc_id, &wmi_p);
			}"""
        new_tf = """			wmi_p.tx_type = GENERIC_NODOWLOAD_ACK_COMP_INDEX;
			/* 6490/peach_v2 proven (oplus 0013/0008): deauth/disassoc need
			 * MGMT_TX_USE_INCORRECT_KEY for FW to accept monitor/helper mgmt TX.
			 * Without this flag FW returns TX_COMP status=1 (DISCARD).
			 * Channel is dynamic (monitor chanfreq above), never hardcoded.
			 *
			 * Stryker/aireplay often send DIRECTED deauth (-c <STA>).
			 * 6490 FW rejects unicast deauth on this no-peer inject STA vdev
			 * (status=1). Broadcast deauth is proven to work and disconnects.
			 * Rewrite unicast RA(addr1) to broadcast for deauth/disassoc only.
			 */
			{
				uint8_t *__fc = (uint8_t *)qdf_nbuf_data((qdf_nbuf_t)tx_frame);
				if (__fc && frmLen >= 2 && (__fc[0] == 0xc0 || __fc[0] == 0xa0)) {
					wmi_p.tx_flags |= MGMT_TX_USE_INCORRECT_KEY;
					if (frmLen >= 10 && !(__fc[4] == 0xff && __fc[5] == 0xff &&
					    __fc[6] == 0xff && __fc[7] == 0xff &&
					    __fc[8] == 0xff && __fc[9] == 0xff)) {
						wma_err_rl("mon_tx: rewrite directed deauth/disassoc to broadcast (Stryker compat)");
						__fc[4] = 0xff; __fc[5] = 0xff; __fc[6] = 0xff;
						__fc[7] = 0xff; __fc[8] = 0xff; __fc[9] = 0xff;
					}
				}
			}
			if (!wmi_p.qdf_ctx) {
				status = QDF_STATUS_E_INVAL;
			} else {
				status = wma_mgmt_unified_cmd_send(tx_vdev,
								   (qdf_nbuf_t)tx_frame,
								   desc_id, &wmi_p);
			}"""
        if old_tf in wma_src:
            wma_src = wma_src.replace(old_tf, new_tf, 1)
            upgraded = True
            print("OK: upgraded wma_data.c nopeer TX with MGMT_TX_USE_INCORRECT_KEY (tx_vdev path)")
        else:
            # older variant used iface->vdev
            old_tf2 = """			wmi_p.tx_type = GENERIC_NODOWLOAD_ACK_COMP_INDEX;
			if (!wmi_p.qdf_ctx) {
				status = QDF_STATUS_E_INVAL;
			} else {
				status = wma_mgmt_unified_cmd_send(iface->vdev,
								   (qdf_nbuf_t)tx_frame,
								   desc_id, &wmi_p);
			}"""
            new_tf2 = old_tf2.replace(
                """			wmi_p.tx_type = GENERIC_NODOWLOAD_ACK_COMP_INDEX;
			if (!wmi_p.qdf_ctx) {""",
                """			wmi_p.tx_type = GENERIC_NODOWLOAD_ACK_COMP_INDEX;
			/* 6490/peach_v2 proven (oplus 0013): deauth/disassoc need WRONG_KEY flag. */
			{
				uint8_t *__fc = (uint8_t *)qdf_nbuf_data((qdf_nbuf_t)tx_frame);
				if (__fc && frmLen >= 2 && (__fc[0] == 0xc0 || __fc[0] == 0xa0)) {
					wmi_p.tx_flags |= MGMT_TX_USE_INCORRECT_KEY;
					if (frmLen >= 10 && !(__fc[4] == 0xff && __fc[5] == 0xff &&
					    __fc[6] == 0xff && __fc[7] == 0xff &&
					    __fc[8] == 0xff && __fc[9] == 0xff)) {
						wma_err_rl("mon_tx: rewrite directed deauth/disassoc to broadcast (Stryker compat)");
						__fc[4] = 0xff; __fc[5] = 0xff; __fc[6] = 0xff;
						__fc[7] = 0xff; __fc[8] = 0xff; __fc[9] = 0xff;
					}
				}
			}
			if (!wmi_p.qdf_ctx) {""")
            if old_tf2 in wma_src:
                wma_src = wma_src.replace(old_tf2, new_tf2, 1)
                upgraded = True
                print("OK: upgraded wma_data.c nopeer TX with MGMT_TX_USE_INCORRECT_KEY (iface->vdev path)")
            else:
                print("WARN: could not auto-upgrade tx_flags for existing nopeer block")
    # Upgrade: Stryker/aireplay directed deauth (-c STA) is rejected by 6490 FW
    # on no-peer inject STA vdev (TX_COMP status=1). Broadcast deauth is proven.
    # Rewrite RA(addr1) to broadcast for deauth/disassoc only; dynamic channel.
    if "rewrite directed deauth/disassoc to broadcast" not in wma_src and "MGMT_TX_USE_INCORRECT_KEY" in wma_src:
        old_rw = """			/* 6490/peach_v2 proven (oplus 0013/0008): deauth/disassoc need
			 * MGMT_TX_USE_INCORRECT_KEY for FW to accept monitor/helper mgmt TX.
			 * Without this flag FW returns TX_COMP status=1 (DISCARD).
			 * Channel is dynamic (monitor chanfreq above), never hardcoded.
			 *
			 * Stryker/aireplay often send DIRECTED deauth (-c <STA>).
			 * 6490 FW rejects unicast deauth on this no-peer inject STA vdev
			 * (status=1). Broadcast deauth is proven to work and disconnects.
			 * Rewrite unicast RA(addr1) to broadcast for deauth/disassoc only.
			 */
			{
				uint8_t *__fc = (uint8_t *)qdf_nbuf_data((qdf_nbuf_t)tx_frame);
				if (__fc && frmLen >= 2 && (__fc[0] == 0xc0 || __fc[0] == 0xa0)) {
					wmi_p.tx_flags |= MGMT_TX_USE_INCORRECT_KEY;
					if (frmLen >= 10 && !(__fc[4] == 0xff && __fc[5] == 0xff &&
					    __fc[6] == 0xff && __fc[7] == 0xff &&
					    __fc[8] == 0xff && __fc[9] == 0xff)) {
						wma_err_rl("mon_tx: rewrite directed deauth/disassoc to broadcast (Stryker compat)");
						__fc[4] = 0xff; __fc[5] = 0xff; __fc[6] = 0xff;
						__fc[7] = 0xff; __fc[8] = 0xff; __fc[9] = 0xff;
					}
				}
			}"""
        new_rw = """			/* 6490/peach_v2 proven (oplus 0013/0008): deauth/disassoc need
			 * MGMT_TX_USE_INCORRECT_KEY for FW to accept monitor/helper mgmt TX.
			 * Without this flag FW returns TX_COMP status=1 (DISCARD).
			 * Channel is dynamic (monitor chanfreq above), never hardcoded.
			 *
			 * Stryker/aireplay often send DIRECTED deauth (-c <STA>).
			 * 6490 FW rejects unicast deauth on this no-peer inject STA vdev
			 * (status=1). Broadcast deauth is proven to work and disconnects.
			 * Rewrite unicast RA(addr1) to broadcast for deauth/disassoc only.
			 */
			{
				uint8_t *__fc = (uint8_t *)qdf_nbuf_data((qdf_nbuf_t)tx_frame);
				if (__fc && frmLen >= 2 && (__fc[0] == 0xc0 || __fc[0] == 0xa0)) {
					wmi_p.tx_flags |= MGMT_TX_USE_INCORRECT_KEY;
					if (frmLen >= 10 && !(__fc[4] == 0xff && __fc[5] == 0xff &&
					    __fc[6] == 0xff && __fc[7] == 0xff &&
					    __fc[8] == 0xff && __fc[9] == 0xff)) {
						wma_err_rl("mon_tx: rewrite directed deauth/disassoc to broadcast (Stryker compat)");
						__fc[4] = 0xff; __fc[5] = 0xff; __fc[6] = 0xff;
						__fc[7] = 0xff; __fc[8] = 0xff; __fc[9] = 0xff;
					}
				}
			}"""
        if old_rw in wma_src:
            wma_src = wma_src.replace(old_rw, new_rw, 1)
            upgraded = True
            print("OK: upgraded wma_data.c directed-deauth->broadcast rewrite for Stryker compat")
        else:
            print("WARN: could not auto-upgrade directed-deauth broadcast rewrite")

    # Upgrade ex18a: route peerless mgmt TX through hidden STA inject vdev
    # (g_cupid_inject_tx_vdev exported by HDD) instead of monitor vdev.
    if "g_cupid_inject_tx_vdev" not in wma_src:
        old_nopeer = """		/* Default safe path (NO helper vdev creation).
		 * NEVER pass NULL peer to wlan_mgmt_txrx_mgmt_frame_tx(): it
		 * returns E_INVAL ("peer passed is NULL") and drops the frame.
		 *
		 * If mgmt_txrx gave us a peer, use normal mgmt_txrx path.
		 * If no peer (monitor peerless mgmt TX), use WMA 4-arg
		 * wma_mgmt_unified_cmd_send() on the monitor vdev itself with a
		 * tagged desc_id; completion hook in wma_mgmt.c frees the slot.
		 * This avoids both NULL-peer EINVAL and helper-vdev FW crash.
		 */
		if (!mgmt_param.chanfreq && iface && iface->ch_freq)
			mgmt_param.chanfreq = iface->ch_freq;

		if (peer) {
			status = wlan_mgmt_txrx_mgmt_frame_tx(peer,
					      wma_handle->mac_context,
					      (qdf_nbuf_t)tx_frame,
					      NULL,
					      tx_frm_ota_comp_cb,
					      WLAN_UMAC_COMP_MLME,
					      &mgmt_param);
			wlan_objmgr_peer_release_ref(peer, WLAN_MGMT_NB_ID);
			peer = NULL;
			wma_err_rl("mon_tx: MGMT_TXRX peer path vdev=%u freq=%u len=%u st=%d",
				   vdev_id, mgmt_param.chanfreq, frmLen, status);
		} else if (iface && iface->vdev) {
			struct wmi_mgmt_params wmi_p = {0};
			struct cupid_mon_slot *slot;
			unsigned long flags;
			uint16_t desc_id;

			if (!READ_ONCE(g_cupid_mon.initialized)) {
				spin_lock_init(&g_cupid_mon.lock);
				mutex_init(&g_cupid_mon.helper_lock);
				qdf_nbuf_queue_init(&g_cupid_mon.pending);
				INIT_WORK(&g_cupid_mon.work, cupid_mon_helper_work);
				WRITE_ONCE(g_cupid_mon.initialized, true);
			}
			spin_lock_irqsave(&g_cupid_mon.lock, flags);
			desc_id = CUPID_MON_DESC_TAG | ((++g_cupid_mon.seq) & CUPID_MON_DESC_SEQ_MASK);
			slot = &g_cupid_mon.slots[desc_id % CUPID_MON_SLOT_COUNT];
			if (slot->nbuf) { qdf_nbuf_free(slot->nbuf); slot->nbuf = NULL; }
			slot->nbuf = (qdf_nbuf_t)tx_frame;
			slot->desc_id = desc_id;
			g_cupid_mon.wma = wma_handle;
			spin_unlock_irqrestore(&g_cupid_mon.lock, flags);

			wmi_p.tx_frame = tx_frame;
			wmi_p.frm_len = (uint16_t)frmLen;
			wmi_p.vdev_id = vdev_id;
			wmi_p.chanfreq = (uint16_t)mgmt_param.chanfreq;
			wmi_p.desc_id = desc_id;
			wmi_p.pdata = qdf_nbuf_data((qdf_nbuf_t)tx_frame);
			wmi_p.qdf_ctx = cds_get_context(QDF_MODULE_ID_QDF_DEVICE);
			wmi_p.tx_type = GENERIC_NODOWLOAD_ACK_COMP_INDEX;
			if (!wmi_p.qdf_ctx) {
				status = QDF_STATUS_E_INVAL;
			} else {
				status = wma_mgmt_unified_cmd_send(iface->vdev,
								   (qdf_nbuf_t)tx_frame,
								   desc_id, &wmi_p);
			}
			if (QDF_IS_STATUS_SUCCESS(status)) {
				atomic64_inc(&g_cupid_mon.wmi_submitted);
				wma_handle->tx_frm_download_comp_cb = NULL;
				wma_handle->umac_data_ota_ack_cb = NULL;
				downld_comp_required = false;
				wma_err_rl("mon_tx: WMI_SUB(nopeer) desc=0x%x vdev=%u freq=%u len=%u sub=%lld",
					   desc_id, vdev_id, mgmt_param.chanfreq, frmLen,
					   atomic64_read(&g_cupid_mon.wmi_submitted));
			} else {
				spin_lock_irqsave(&g_cupid_mon.lock, flags);
				if (slot->nbuf == (qdf_nbuf_t)tx_frame && slot->desc_id == desc_id) {
					slot->nbuf = NULL; slot->desc_id = 0;
				}
				spin_unlock_irqrestore(&g_cupid_mon.lock, flags);
				wma_err_rl("mon_tx: WMI_FAIL(nopeer) st=%d vdev=%u freq=%u len=%u",
					   status, vdev_id, mgmt_param.chanfreq, frmLen);
			}
		} else {
			status = QDF_STATUS_E_INVAL;
			wma_err_rl("mon_tx: no vdev for monitor mgmt tx (vdev=%u)", vdev_id);
		}
	}"""
        new_nopeer = """		/* Default safe path (NO helper vdev creation, NO NULL peer).
		 * NEVER pass NULL peer to wlan_mgmt_txrx_mgmt_frame_tx(): it
		 * returns E_INVAL ("peer passed is NULL") and drops the frame.
		 *
		 * ex18a route: monitor mgmt TX may be dropped by FW on monitor vdev.
		 * HDD creates a hidden STA inject vdev (driver-native path) and
		 * exports g_cupid_inject_tx_vdev. Use it for peerless mgmt TX when
		 * present. Keep monitor chanfreq (inject STA may have no chan).
		 */
		if (!mgmt_param.chanfreq && iface && iface->ch_freq)
			mgmt_param.chanfreq = iface->ch_freq;

		if (peer) {
			status = wlan_mgmt_txrx_mgmt_frame_tx(peer,
					      wma_handle->mac_context,
					      (qdf_nbuf_t)tx_frame,
					      NULL,
					      tx_frm_ota_comp_cb,
					      WLAN_UMAC_COMP_MLME,
					      &mgmt_param);
			wlan_objmgr_peer_release_ref(peer, WLAN_MGMT_NB_ID);
			peer = NULL;
			wma_err_rl("mon_tx: MGMT_TXRX peer path vdev=%u freq=%u len=%u st=%d",
				   vdev_id, mgmt_param.chanfreq, frmLen, status);
		} else if (iface && iface->vdev) {
			struct wmi_mgmt_params wmi_p = {0};
			struct cupid_mon_slot *slot;
			unsigned long flags;
			uint16_t desc_id;
			uint8_t tx_vdev_id = vdev_id;
			struct wlan_objmgr_vdev *tx_vdev = iface->vdev;
			extern uint8_t g_cupid_inject_tx_vdev;

			/* Prefer hidden STA inject vdev created by HDD (ex18a).
			 * Dynamic channel: monitor iface->ch_freq (never hardcoded).
			 * No sleep here: this path can run in softirq context.
			 */
			{
				uint8_t __inj = READ_ONCE(g_cupid_inject_tx_vdev);
				if (__inj != 0xFF &&
				    __inj < wma_handle->max_bssid &&
				    wma_handle->interfaces[__inj].vdev) {
					tx_vdev_id = __inj;
					tx_vdev = wma_handle->interfaces[__inj].vdev;
				} else {
					wma_err_rl("mon_tx: inject vdev not ready, fallback mon_vdev=%u freq=%u (enable mon_inject_enable/default on and wait after monitor up)",
						   vdev_id, mgmt_param.chanfreq);
				}
			}

			if (!READ_ONCE(g_cupid_mon.initialized)) {
				spin_lock_init(&g_cupid_mon.lock);
				mutex_init(&g_cupid_mon.helper_lock);
				qdf_nbuf_queue_init(&g_cupid_mon.pending);
				INIT_WORK(&g_cupid_mon.work, cupid_mon_helper_work);
				WRITE_ONCE(g_cupid_mon.initialized, true);
			}
			spin_lock_irqsave(&g_cupid_mon.lock, flags);
			desc_id = CUPID_MON_DESC_TAG | ((++g_cupid_mon.seq) & CUPID_MON_DESC_SEQ_MASK);
			slot = &g_cupid_mon.slots[desc_id % CUPID_MON_SLOT_COUNT];
			if (slot->nbuf) { qdf_nbuf_free(slot->nbuf); slot->nbuf = NULL; }
			slot->nbuf = (qdf_nbuf_t)tx_frame;
			slot->desc_id = desc_id;
			g_cupid_mon.wma = wma_handle;
			spin_unlock_irqrestore(&g_cupid_mon.lock, flags);

			wmi_p.tx_frame = tx_frame;
			wmi_p.frm_len = (uint16_t)frmLen;
			wmi_p.vdev_id = tx_vdev_id;
			wmi_p.chanfreq = (uint16_t)mgmt_param.chanfreq;
			wmi_p.desc_id = desc_id;
			wmi_p.pdata = qdf_nbuf_data((qdf_nbuf_t)tx_frame);
			wmi_p.qdf_ctx = cds_get_context(QDF_MODULE_ID_QDF_DEVICE);
			wmi_p.tx_type = GENERIC_NODOWLOAD_ACK_COMP_INDEX;
			if (!wmi_p.qdf_ctx) {
				status = QDF_STATUS_E_INVAL;
			} else {
				status = wma_mgmt_unified_cmd_send(tx_vdev,
								   (qdf_nbuf_t)tx_frame,
								   desc_id, &wmi_p);
			}
			if (QDF_IS_STATUS_SUCCESS(status)) {
				atomic64_inc(&g_cupid_mon.wmi_submitted);
				wma_handle->tx_frm_download_comp_cb = NULL;
				wma_handle->umac_data_ota_ack_cb = NULL;
				downld_comp_required = false;
				wma_err_rl("mon_tx: WMI_SUB(nopeer) desc=0x%x mon_vdev=%u tx_vdev=%u freq=%u len=%u flags=0x%x sub=%lld",
					   desc_id, vdev_id, tx_vdev_id, mgmt_param.chanfreq, frmLen,
					   (unsigned)wmi_p.tx_flags, atomic64_read(&g_cupid_mon.wmi_submitted));
			} else {
				spin_lock_irqsave(&g_cupid_mon.lock, flags);
				if (slot->nbuf == (qdf_nbuf_t)tx_frame && slot->desc_id == desc_id) {
					slot->nbuf = NULL; slot->desc_id = 0;
				}
				spin_unlock_irqrestore(&g_cupid_mon.lock, flags);
				wma_err_rl("mon_tx: WMI_FAIL(nopeer) st=%d mon_vdev=%u tx_vdev=%u freq=%u len=%u",
					   status, vdev_id, tx_vdev_id, mgmt_param.chanfreq, frmLen);
			}
		} else {
			status = QDF_STATUS_E_INVAL;
			wma_err_rl("mon_tx: no vdev for monitor mgmt tx (vdev=%u)", vdev_id);
		}
	}"""
        if old_nopeer in wma_src:
            wma_src = wma_src.replace(old_nopeer, new_nopeer, 1)
            upgraded = True
            print("OK: upgraded wma_data.c peerless TX to use ex18a hidden inject vdev")
        else:
            print("WARN: could not find safe no-peer TX block to upgrade for ex18a inject vdev")

    # 方案C (cupid): keep mon_helper_enable default ON.
    # WMI-only helper vdev has no HDD adapter, so no orphan cupidinj0 and no
    # con_mode 4->0 reboot. TX path includes MGMT_TX_USE_INCORRECT_KEY + broadcast
    # rewrite for deauth/disassoc (proven on 6490).

    # Default direct_dp off: when helper is disabled this selects the
    # safe mgmt descriptor/WMI path (no helper vdev creation, no crash).
    # When helper is enabled it selects WMI mgmt cmd over Pure DP.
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
        "\t\t \"When helper enabled: 1=Pure DP, 0=WMI mgmt. When helper disabled: 0=mgmt descriptor/WMI path (default, safe), 1=DP-direct debug.\");"
    )
    if old_dp_def in wma_src:
        wma_src = wma_src.replace(old_dp_def, new_dp_def, 1)
        upgraded = True
        print("OK: upgraded mon_direct_dp default to false (safe mgmt path)")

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
    if intr_guard_anchor in dmain_src and dmain_src.count("dp_intr_id >= wlan_cfg_get_num_contexts(soc->wlan_cfg_ctx)") < 1:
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

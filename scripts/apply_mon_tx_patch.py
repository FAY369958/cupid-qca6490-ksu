#!/usr/bin/env python3
"""Add __hdd_mon_hard_start_xmit -> wma_tx_packet() with diagnostic logs to qcacld-3.0 (ac312f8b)."""
import pathlib, sys

path = pathlib.Path(sys.argv[1])
src = path.read_text()

if "hdd_mon_hard_start_xmit" in src:
    print("INFO: hdd_mon_hard_start_xmit already present, skipping.")
    sys.exit(0)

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
\t\thdd_err_rl("%s: drop: null skb=%pK adapter=%pK", __func__, skb, adapter);
\t\tif (skb)
\t\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}

\tif (skb_linearize(skb)) {
\t\thdd_err_rl("%s: drop: skb_linearize failed len=%u", __func__, skb->len);
\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}

\tif (skb->len < 24) {
\t\thdd_err_rl("%s: drop: skb->len=%u < 24", __func__, skb->len);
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
\t\thdd_err_rl("%s: drop: bad frm_len=%u (rtap=%u skb=%u)",
\t\t\t   __func__, frm_len, rtap_len, skb->len);
\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}

\twma_ctx = __cds_get_context(QDF_MODULE_ID_WMA, __func__);
\tif (!wma_ctx) {
\t\thdd_err_rl("%s: drop: wma_ctx is NULL (vdev=%u mode=%d)",
\t\t\t   __func__, adapter->vdev_id, adapter->device_mode);
\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}

\tstatus = cds_packet_alloc(frm_len, (void **)&buf, &pkt);
\tif (!QDF_IS_STATUS_SUCCESS(status) || !buf || !pkt) {
\t\thdd_err_rl("%s: drop: cds_packet_alloc failed status=%d len=%u",
\t\t\t   __func__, status, frm_len);
\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}

\tqdf_mem_copy(buf, frame_ptr, frm_len);
\tkfree_skb(skb);

\tstatus = wma_tx_packet(wma_ctx, pkt, frm_len,
\t\t\t       TXRX_FRM_802_11_MGMT, ANI_TXDIR_TODS,
\t\t\t       0, NULL, NULL, NULL, NULL,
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

path.write_text(src.replace(ops_anchor, ops_replacement, 1))
print("OK: patched wlan_hdd_main.c with diagnostic mon_tx logging")

# Ensure monitor netdev brings carrier UP and starts TX queues in __hdd_mon_open()
src = path.read_text()
mon_open_marker = "mon_tx: carrier_on"
if mon_open_marker not in src:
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
    path.write_text(src.replace(old_open, new_open, 1))
    print("OK: patched __hdd_mon_open with netif_carrier_on + netif_tx_start_all_queues")

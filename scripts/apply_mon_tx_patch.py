#!/usr/bin/env python3
"""Add __hdd_mon_hard_start_xmit -> wma_tx_packet() to qcacld-3.0 (ac312f8b)."""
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

\tif (!skb || !adapter || !adapter->deflink) {
\t\tif (skb)
\t\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}

\tif (skb->len < 24) {
\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}

\t/* Skip radiotap header if present (version 0) */
\tif (skb->len >= 8 && skb->data[0] == 0 && skb->data[1] == 0) {
\t\trtap_len = skb->data[2] | (skb->data[3] << 8);
\t\tif (rtap_len >= skb->len) {
\t\t\tkfree_skb(skb);
\t\t\treturn NETDEV_TX_OK;
\t\t}
\t}

\tframe_ptr = skb->data + rtap_len;
\tfrm_len = (uint16_t)(skb->len - rtap_len);
\tif (frm_len < 24 || frm_len > 2352) {
\t\tkfree_skb(skb);
\t\treturn NETDEV_TX_OK;
\t}

\twma_ctx = __cds_get_context(QDF_MODULE_ID_WMA);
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
\t\t\t       0, NULL, NULL, NULL, NULL,
\t\t\t       0, adapter->vdev_id, false, 0,
\t\t\t       0, 0);
\tif (!QDF_IS_STATUS_SUCCESS(status)) {
\t\thdd_err_rl("%s: Monitor management frame Tx failed: %d",
\t\t\t   __func__, status);
\t}

\treturn NETDEV_TX_OK;
}

static netdev_tx_t hdd_mon_hard_start_xmit(struct sk_buff *skb,
\t\t\t\t\t    struct net_device *net_dev)
{
\tnetdev_tx_t ret;
\tstruct osif_vdev_sync *vdev_sync;

\tif (osif_vdev_sync_trans_start(net_dev, &vdev_sync)) {
\t\tkfree_skb(skb);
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
print("OK: patched wlan_hdd_main.c with hdd_mon_hard_start_xmit -> wma_tx_packet()")

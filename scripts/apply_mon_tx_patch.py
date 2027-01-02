#!/usr/bin/env python3
"""
Monitor injection patcher (v47) for Xiaomi 12 (cupid, QCA6490 / qcacld-3.0).

v46 = prewipe 时序修正（真机日志钉死卡死机制后的一次性修复）：
  - 真机 live-dmesg 铁证：所有卡死 = "PSOC_x VDEV_x: DELETE requested,
    waiting for STOP response" -> QDF rsp_timer 超时 -> SSR。v45 的
    prewipe 仅等 50ms，FW 的 STOP 状态机来不及完成，后续 DELETE 就
    发出去了。
  - v46 将 prewipe 等待改为 STOP 后 300ms + DOWN 后 300ms，确保 SME
    的 WMI_VDEV_DELETE 发出前 FW 已结束 STOP/状态清理，response 可
    按时返回，不再触发 rsp_timer。

v45 = 根治退出卡死（保留 cupidinj0 注入路线）：
  - 真相链：v39 的"con_mode 恢复前销毁 cupidinj0"钩子 anchor 从未匹配
    （编译进去但从未被调用 -> cupidinj0 恒为 orphan -> FW 侧 vdev delete
    超时/assert -> 卡死重启）；v40 修好 anchor 的本地匹配但 CI pinned 树
    仍不匹配；v41-v44 干脆删掉了钩子。也就是说销毁逻辑从未真正生效过。
  - v45 恢复销毁钩子并加三级 anchor fallback（R1 精确 / R2 宽松 /
    R3 cleanup_scan_queue+stop_all 相邻结构），任一命中即接线。
  - 新增 FW prewipe：销毁前直接给 FW 发 VDEV_STOP + VDEV_DOWN（v39/v40
    的销毁缺这一步），让 SME 后续的 WMI_VDEV_DELETE 能被 FW 确认，
    而不是 13s 超时后 SSR。分步计时日志保留，卡在哪一步一目了然。

v44 = 方向纠正（真机结论：直连 DP 路线伴随退出卡死/联网卡死/bootloop，不采用）：
  - mon_inject_legacy 默认 TRUE：恢复 build-38/39 已验证的 cupidinj0 +
    WMI 注入路线（抓包/注入/扫描全部正常，TX 成功率 96%）。
  - mon_inject_dp 默认 FALSE：直连 DP exception 路线降级为实验参数。
  - 退出卡死为 cupidinj0 固有 FW 层遗留问题（build-38/39 相同）：退出监听/
    con_mode 恢复前请先 `echo 0 > mon_inject_legacy` 并确认 hdd_stop 的
    WARNING 不再出现；根治方案为后续 self-peer（monitor vdev 上
    WMI self peer，无独立 FW vdev，退出零清理），待验证。

v43 = v42 + 全面自查修复：
  1. mon_open 时 objmgr vdev 尚未 attach（dmesg 实证 vdev_id=255）：
     carrier_on/TX 队列启动改为无条件执行（netdev 层状态，不依赖 vdev_id）；
     raw_encap/flow_pool_map 在首帧 TX 时 lazy 补做（幂等）——修复 v40 以来
     这两个 vdev 参数操作实际作用在无效 vdev_id 上的缺陷。
  2. DP_TX completion status != 0 时 rate-limited 打日志，dmesg 可直接观察
     FW 拒绝注入帧的证据（配合 mon_stats 的 dp_ok/dp_err）。
  3. hdd_stop 钩子检测 cupidinj0 残留并告警：legacy 会话退出前忘关
     mon_inject_legacy 时，提示 con_mode 切换的 vdev delete 卡死风险。

v42 = v41 + 真机反馈加固（QCA6490 真机数据显示 v41 直连 DP 路线 TX 链路通畅：
dp_sub=2990 dp_fail=0 dp_rel=2990，但退出/切模式阶段仍出现卡死重启，根因未定）：
  1. TX completion status 分离统计：dp_ok（status==0，FW 报告发送成功）与
     dp_err（status!=0，FW 拒绝/失败）分开计数 —— 之前 dp_rel 只有总量，
     无法区分“FW 真发了”还是“FW 收下但丢弃”。
  2. 新增 mon_inject_dp 参数（默认 1）：置 0 = rx_only 纯抓包恢复模式
     （monitor TX 直接丢弃，RX 抓包不受影响），用于隔离“monitor vdev 上
     的 TX 是否是 FW 不稳定的诱因”，且不需要重新构建。
  3. mon_stats route 显示三态：legacy / dp_exc / rx_only。

默认路线不变：monitor vdev（con_mode=4 的 wlan0）直连 DP exception 发送
（cdp_tx_send_exc + htt_cmn_pkt_type_raw + HTT ext2 元数据），不创建 cupidinj0：
  - peer_id=CDP_INVALID_PEER(0xffff) -> TCL 按 vdev->htt_tcl_metadata
    （VDEV_BASED、自身 vdev_id）路由，无需任何 peer。
  - per-frame 可选速率/重传参数经扩展的 cdp_tx_exception_metadata 由
    dp_tx_add_injection_metadata() 写入 HTT ext2；默认关闭（mon_inject_rate）。
  - 旧 build-38 隐藏 cupidinj0 + WMI 路线保留，开关 mon_inject_legacy（默认 0）。
    注意：legacy 会话结束后 cupidinj0 仍存在，con_mode 4->0 前必须
    `echo 0 > mon_inject_legacy`；即便如此退出阶段仍可能触发历史上
    sme_vdev_delete 超时问题（FW 侧清理），这是 legacy 固有风险。

Pinned baseline (sources.json):
  - qcacld-3.0        @ ac312f8b
  - qca-wifi-host-cmn @ 5ae9b522

Layers:
  1. wlan_hdd_main.c: radiotap TX validation, vdev_id guard, pData=buf,
                      carrier_on + tx_queues_started; v41/v42: monitor TX
                      三级分流 —— legacy / dp_exc（cupid_mon_xmit_dp_exc）/
                      rx_only；mon_inject_legacy、mon_inject_dp、
                      mon_inject_rate 参数。
  2. wma_data.c:      legacy 隐藏 helper vdev 引擎（仅 legacy 用，保持原样），
                      cupid_mon_dp_submit_notify()；v42: release notify 按
                      completion status 分离 dp_ok/dp_err，mon_stats 全量展示。
  3. wma_mgmt.c:      tagged desc_id (0xE000|seq) completion interception,
                      DMA unmap + qdf_nbuf_free (zero leak)（legacy WMI 用）。
  4. dp_tx.c:         allow non-DATA frames in dp_tx_prepare_raw() for raw
                      injection, report completion count in
                      dp_tx_desc_release() for DP_TX_DESC_FLAG_TO_FW frames;
                      dp_tx_add_injection_metadata() 挂到 dp_tx_send_exception()
                      的 is_tx_sniffer 分支（ext2 补填）。
  4b. cdp_txrx_cmn_struct.h: cdp_tx_exception_metadata 尾部扩展
                      chanfreq/preamble/mcs/nss/bw/gi/retries 字段。
  5. dp_main.c:       dp_monitor_poll_tx_completions() in dp_interrupt_timer()
                      (monitor/poll TX completion drain).
"""
import pathlib
import re
import sys

hdd_path = pathlib.Path(sys.argv[1]).resolve()
wma_data_path = hdd_path.parents[2] / "wma/src/wma_data.c"
wma_mgmt_path = hdd_path.parents[2] / "wma/src/wma_mgmt.c"
cmn_dp_dir = hdd_path.parents[4] / "qca-wifi-host-cmn/dp/wifi3.0"
dp_tx_path = cmn_dp_dir / "dp_tx.c"
dp_main_path = cmn_dp_dir / "dp_main.c"
cmn_struct_path = cmn_dp_dir.parent / "inc/cdp_txrx_cmn_struct.h"

for p in (hdd_path, wma_data_path, wma_mgmt_path, dp_tx_path, dp_main_path,
          cmn_struct_path):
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
    ops_replacement = """/* cupid v41: default injection = direct DP exception TX on the monitor
 * vdev itself (wlan0 in con_mode=4). Frames leave via TCL with
 * htt_cmn_pkt_type_raw + HTT ext2 metadata; firmware needs no peer and no
 * host-side hidden vdev, so stopping capture or restoring con_mode 4->0
 * cannot conflict with any injected context anymore.
 *
 * The proven build-38 hidden cupidinj0 + WMI mgmt TX route is kept as a
 * debugging fallback behind mon_inject_legacy=1 (default OFF). Legacy-only
 * teardown risks (orphan vdev on mode switch) apply only when it is on.
 *
 * R2: creation is async (workqueue) so mon_open never blocks.
 */
static struct hdd_adapter *g_cupid_inject_adapter;
static struct hdd_adapter *g_cupid_inject_mon_adapter;
uint8_t g_cupid_inject_tx_vdev = 0xFF; /* visible to WMA (same module) */
static DEFINE_MUTEX(g_cupid_inject_lock);
static uint8_t g_cupid_inject_mac_nonce;
static bool g_cupid_inject_want;
static uint32_t g_cupid_inject_gen;
static void cupid_mon_inject_work_fn(struct work_struct *work);
static DECLARE_WORK(g_cupid_inject_work, cupid_mon_inject_work_fn);

static int cupid_mon_inject_legacy_set(const char *val,
				       const struct kernel_param *kp)
{
	bool enabled;
	int ret;

	ret = kstrtobool(val, &enabled);
	if (ret)
		return ret;
	cupid_mon_inject_legacy = enabled;
	if (enabled) {
		struct hdd_adapter *mon;

		mutex_lock(&g_cupid_inject_lock);
		mon = g_cupid_inject_mon_adapter;
		g_cupid_inject_want = true;
		mutex_unlock(&g_cupid_inject_lock);
		if (mon) {
			hdd_err_rl("cupid_inject: legacy enabled, scheduling async create mon_vdev=%u",
				   mon->vdev_id);
			schedule_work(&g_cupid_inject_work);
		} else {
			hdd_err_rl("cupid_inject: legacy enabled, will create when monitor opens");
		}
	} else {
		cupid_mon_clear_inject_adapter();
		hdd_err_rl("cupid_inject: legacy disabled, routing cleared");
	}
	return 0;
}

static const struct kernel_param_ops cupid_mon_inject_legacy_ops = {
	.set = cupid_mon_inject_legacy_set,
	.get = param_get_bool,
};

module_param_cb(mon_inject_legacy, &cupid_mon_inject_legacy_ops,
		&cupid_mon_inject_legacy, 0644);
MODULE_PARM_DESC(mon_inject_legacy,
		 "1=hidden cupidinj0 STA + WMI mgmt TX route (v44 DEFAULT, "
		 "proven capture+inject). 0=direct DP exception TX on the monitor "
		 "vdev (experimental). Disable (echo 0) before con_mode switch when "
		 "legacy was used.");

module_param_named(mon_inject_dp, cupid_mon_inject_dp, bool, 0644);
MODULE_PARM_DESC(mon_inject_dp,
		 "EXPERIMENTAL direct DP exception TX on the monitor vdev "
		 "(0=DEFAULT/OFF; legacy route is used instead). Set 1 only for "
		 "debugging the direct-DP experiment - real-device testing showed "
		 "instability with this route active.");

module_param_named(mon_inject_rate, cupid_mon_inject_rate, bool, 0644);
MODULE_PARM_DESC(mon_inject_rate,
		 "Apply radiotap rate/MCS + single-shot retry overrides on the "
		 "direct DP injection path (0=firmware default rate, default; "
		 "1=per-frame overrides, flip on only after the basic path is "
		 "proven).");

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
	g_cupid_inject_gen++;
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
	g_cupid_inject_gen++;
	mutex_unlock(&g_cupid_inject_lock);
}

/* cupid: con_mode 4->0 恢复前，把 hidden STA inject vdev (cupidinj0)
 * 用正常 HDD teardown 序列彻底销毁，避免 orphan vdev 触发 FW assert。
 * 只在 mode switch 路径调用；普通 monitor ifdown 仍复用 adapter。
 */
static __maybe_unused void cupid_mon_destroy_inject_adapter(struct hdd_context *hdd_ctx)
{
	struct hdd_adapter *inj;
	unsigned long t0;

	mutex_lock(&g_cupid_inject_lock);
	inj = g_cupid_inject_adapter;
	g_cupid_inject_adapter = NULL;
	g_cupid_inject_tx_vdev = 0xFF;
	g_cupid_inject_want = false;
	g_cupid_inject_mon_adapter = NULL;
	g_cupid_inject_gen++; /* invalidate in-flight async create */
	mutex_unlock(&g_cupid_inject_lock);

	if (!inj || inj->magic != WLAN_HDD_ADAPTER_MAGIC) {
		hdd_err_rl("cupid_inject: destroy skip inj=%pK magic_ok=%d",
			   inj,
			   inj ? inj->magic == WLAN_HDD_ADAPTER_MAGIC : 0);
		return;
	}

	t0 = jiffies;
	hdd_err_rl("cupid_inject: destroy begin vdev=%u iface_opened=%u session_opened=%u",
		   inj->vdev_id,
		   test_bit(DEVICE_IFACE_OPENED, &inj->event_flags) ? 1 : 0,
		   test_bit(SME_SESSION_OPENED, &inj->event_flags) ? 1 : 0);
	/* cupid v45: firmware prewipe - put the hidden STA vdev into idle
	 * BEFORE the SME teardown, so the WMI_VDEV_DELETE issued by SME gets
	 * confirmed instead of timing out (~13s) and triggering SSR.
	 */
	{
		extern void cupid_mon_helper_prewipe(uint8_t vdev_id);

		cupid_mon_helper_prewipe(inj->vdev_id);
	}
	hdd_stop_adapter(hdd_ctx, inj);
	hdd_err_rl("cupid_inject: destroy stop_adapter done vdev=%u took=%ums",
		   inj->vdev_id, jiffies_to_msecs(jiffies - t0));
	hdd_deinit_adapter(hdd_ctx, inj, false);
	hdd_err_rl("cupid_inject: destroy deinit_adapter done vdev=%u took=%ums",
		   inj->vdev_id, jiffies_to_msecs(jiffies - t0));
	hdd_close_adapter(hdd_ctx, inj, false);
	hdd_err_rl("cupid_inject: destroy close_adapter done vdev=%u took=%ums",
		   inj->vdev_id, jiffies_to_msecs(jiffies - t0));
}

static void cupid_mon_schedule_inject(struct hdd_adapter *mon_adapter)
{
	if (!cupid_mon_inject_legacy || !mon_adapter)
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
	struct hdd_context *hdd_ctx = NULL;
	struct hdd_adapter *inj = NULL;
	struct hdd_adapter_create_param params = {0};
	uint8_t mac[QDF_MAC_ADDR_SIZE];
	uint8_t mon_mac[QDF_MAC_ADDR_SIZE];
	uint8_t *base_mac;
	uint8_t nonce;
	bool have_mon_mac = false;
	int ret;

	if (!cupid_mon_inject_legacy)
		return -EOPNOTSUPP;
	if (!mon_adapter)
		return -EINVAL;

	/* Snapshot under lock to avoid racing monitor teardown/mode switch.
	 * Do not dereference mon_adapter before confirming it is still current.
	 */
	mutex_lock(&g_cupid_inject_lock);
	if (!g_cupid_inject_want || !cupid_mon_inject_legacy ||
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
	{
	uint32_t __gen = g_cupid_inject_gen;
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
		if (g_cupid_inject_mon_adapter == mon_adapter &&
		    g_cupid_inject_gen == __gen && g_cupid_inject_want) {
			g_cupid_inject_adapter = inj;
			g_cupid_inject_tx_vdev = 0xFF;
		}
		mutex_unlock(&g_cupid_inject_lock);
		return ret;
	}

	mutex_lock(&g_cupid_inject_lock);
	if (!g_cupid_inject_want || !cupid_mon_inject_legacy ||
	    g_cupid_inject_mon_adapter != mon_adapter ||
	    g_cupid_inject_gen != __gen) {
		/* Monitor went down / mode changed while we were creating.
		 * Destroy the new adapter to avoid orphan cupidinj0 on con_mode
		 * restore (the original v39 leak point). */
		mutex_unlock(&g_cupid_inject_lock);
		hdd_err_rl("cupid_inject: created but stale (gen/want changed), destroying vdev=%u",
			   inj->vdev_id);
		hdd_stop_adapter(hdd_ctx, inj);
		hdd_deinit_adapter(hdd_ctx, inj, false);
		hdd_close_adapter(hdd_ctx, inj, false);
		return -ECANCELED;
	}
	g_cupid_inject_adapter = inj;
	g_cupid_inject_tx_vdev = inj->vdev_id;
	mutex_unlock(&g_cupid_inject_lock);
	hdd_err_rl("cupid_inject: hidden STA vdev ready vdev_id=%u mac=" QDF_MAC_ADDR_FMT,
		   inj->vdev_id, QDF_MAC_ADDR_REF(mac));
	return 0;
	}
}

static void cupid_mon_inject_work_fn(struct work_struct *work)
{
	struct hdd_adapter *mon;
	int ret;

	if (!cupid_mon_inject_legacy)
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

/* cupid v41: decode radiotap TX hints for the direct DP injection path.
 * Everything decoded here is optional; missing fields leave the ext2
 * override bits clear so firmware falls back to vdev context / rate
 * adaptation. Uses the kernel radiotap iterator for spec-correct
 * alignment handling (incl. extended present bitmaps).
 */
static void cupid_mon_rtap_parse(const uint8_t *rt, uint16_t rt_len,
				 uint32_t *rt_freq, uint8_t *rate_500k,
				 uint8_t *mcs_idx, bool *has_rate,
				 bool *has_mcs)
{
	struct ieee80211_radiotap_iterator it;
	int ret;

	ret = ieee80211_radiotap_iterator_init(&it,
			(struct ieee80211_radiotap_header *)rt,
			rt_len, NULL);
	while (!ret) {
		ret = ieee80211_radiotap_iterator_next(&it);
		if (ret)
			break;
		switch (it.this_arg_index) {
		case IEEE80211_RADIOTAP_RATE:
			*rate_500k = *it.this_arg;
			*has_rate = true;
			break;
		case IEEE80211_RADIOTAP_CHANNEL:
			*rt_freq = it.this_arg[0] | (it.this_arg[1] << 8);
			break;
		case IEEE80211_RADIOTAP_MCS:
			*mcs_idx = it.this_arg[2];
			*has_mcs = true;
			break;
		default:
			break;
		}
	}
}

/* cupid v41: direct DP exception injection on the monitor vdev itself.
 * Strip radiotap and hand the raw 802.11 frame to the TCL exception path:
 *   - peer_id=CDP_INVALID_PEER -> TCL routes via vdev->htt_tcl_metadata
 *     (VDEV_BASED, own vdev_id), no peer needed.
 *   - tx_encap_type=htt_cmn_pkt_type_raw + sec_type=CDP_INVALID_SEC_TYPE.
 *   - is_tx_sniffer=1 -> DP adds standalone/host-opaque ext2 metadata and
 *     marks the desc TO_FW; dp_tx_add_injection_metadata() layers optional
 *     per-frame TX params on top of that same ext2 metadata.
 * On success DP owns the skb (freed at TX completion); on failure the skb
 * is returned and freed here. Always consumes skb.
 */
static netdev_tx_t cupid_mon_xmit_dp_exc(struct sk_buff *skb,
					 struct hdd_adapter *adapter,
					 uint16_t rtap_len, uint16_t frm_len)
{
	struct cdp_tx_exception_metadata exc = {0};
	ol_txrx_soc_handle soc;
	qdf_nbuf_t unsent;
	uint32_t rt_freq = 0, chanfreq = 0;
	uint8_t rate_500k = 0, mcs_idx = 0;
	bool has_rate = false, has_mcs = false;
	static int dp_exc_limit_done;
	static int dp_exc_vdev_ready;
	static uint16_t dp_cookie = 0xC1D0;

	extern void cupid_mon_dp_submit_notify(int ok);

	if (adapter->vdev_id == 0xFF) {
		kfree_skb(skb);
		return NETDEV_TX_OK;
	}
	soc = cds_get_context(QDF_MODULE_ID_SOC);
	if (!soc) {
		kfree_skb(skb);
		return NETDEV_TX_OK;
	}

	cupid_mon_rtap_parse(skb->data, rtap_len, &rt_freq, &rate_500k,
			     &mcs_idx, &has_rate, &has_mcs);

	exc.peer_id = CDP_INVALID_PEER;
	/* tid 0: HTT_TX_EXT_TID_INVALID OOBs pdev->tid_stats
	 * (CDP_MAX_DATA_TIDS=9), so use the safe exception-path value. */
	exc.tid = 0;
	exc.tx_encap_type = htt_cmn_pkt_type_raw;
	exc.sec_type = CDP_INVALID_SEC_TYPE;
	exc.is_tx_sniffer = 1;
	/* dp_check_exc_metadata() rejects sniffer frames with cookie 0. */
	dp_cookie++;
	if (dp_cookie < 0xC1D0)
		dp_cookie = 0xC1D0;
	exc.ppdu_cookie = dp_cookie;

	/* Prefer the channel the monitor vdev was started on; radiotap
	 * channel is the fallback. 0 -> firmware uses the vdev home channel.
	 */
	if (adapter->mon_chan_freq)
		chanfreq = adapter->mon_chan_freq;
	else if (rt_freq)
		chanfreq = rt_freq;
	if (chanfreq) {
		exc.valid_chanfreq = 1;
		exc.chanfreq = (uint16_t)chanfreq;
	}

	if (cupid_mon_inject_rate) {
		if (has_mcs && mcs_idx <= 11) {
			exc.valid_preamble = 1;
			exc.preamble_type = HTT_TX_MSDU_EXT2_DESC_PREAM_HT;
			exc.valid_mcs_mask = 1;
			exc.mcs_mask = 1u << mcs_idx;
			exc.valid_nss_mask = 1;
			exc.nss_mask = 1u << (mcs_idx >> 3);
		} else if (has_rate) {
			/* radiotap rate is in 0.5 Mb/s units */
			static const uint8_t ofdm_tbl[8] = {
				12, 18, 24, 36, 48, 72, 96, 108 };
			static const uint8_t cck_tbl[4] = { 2, 4, 11, 22 };
			uint8_t idx = 0xFF, i;

			for (i = 0; i < 8; i++) {
				if (rate_500k == ofdm_tbl[i]) {
					idx = i;
					exc.preamble_type =
						HTT_TX_MSDU_EXT2_DESC_PREAM_OFDM;
					break;
				}
			}
			for (i = 0; i < 4 && idx == 0xFF; i++) {
				if (rate_500k == cck_tbl[i]) {
					idx = i;
					exc.preamble_type =
						HTT_TX_MSDU_EXT2_DESC_PREAM_CCK;
					break;
				}
			}
			if (idx != 0xFF) {
				exc.valid_preamble = 1;
				exc.valid_mcs_mask = 1;
				exc.mcs_mask = 1u << idx;
			}
		}
		exc.valid_retries = 1;
		exc.retry_limit = 1; /* transmit once, no retries */
	}

	if (!dp_exc_vdev_ready && adapter->vdev_id != 0xFF) {
		/* cupid v43: mon_open runs before the objmgr vdev attaches
		 * (vdev_id=0xFF there), so the raw-encap vdev param and the TX
		 * flow-pool mapping may have been skipped. Redo them lazily on
		 * the first frame when vdev_id is guaranteed valid; both are
		 * idempotent (param set + create_flow_pool reattach). */
		cdp_config_param_type vdev_param = {0};
		QDF_STATUS raw_status;

		vdev_param.cdp_vdev_param_tx_encap = htt_cmn_pkt_type_raw;
		raw_status = cdp_txrx_set_vdev_param(soc, adapter->vdev_id,
						     CDP_TX_ENCAP_TYPE, vdev_param);
		(void)cdp_flow_pool_map(soc, OL_TXRX_PDEV_ID, adapter->vdev_id);
		dp_exc_vdev_ready = 1;
		hdd_err_rl("mon_tx: lazy raw_encap+pool_map vdev=%u st=%d",
			   adapter->vdev_id, raw_status);
	}

	if (!dp_exc_limit_done) {
		/* Default num_msdu_exception_desc may be 0; without the bump
		 * dp_tx_exception_limit_check() rejects every frame. */
		cdp_soc_set_param(soc, DP_SOC_PARAM_MSDU_EXCEPTION_DESC, 4096);
		dp_exc_limit_done = 1;
		hdd_err_rl("mon_tx: bumped MSDU_EXCEPTION_DESC=4096");
	}

	qdf_nbuf_set_next((qdf_nbuf_t)skb, NULL);
	qdf_nbuf_pull_head((qdf_nbuf_t)skb, rtap_len);

	unsent = cdp_tx_send_exc(soc, adapter->vdev_id, (qdf_nbuf_t)skb, &exc);
	if (unsent) {
		cupid_mon_dp_submit_notify(0);
		hdd_err_rl("mon_tx: DP_EXC_FAIL vdev=%u freq=%u len=%u rtap=%u",
			   adapter->vdev_id, (unsigned)chanfreq,
			   (unsigned)qdf_nbuf_len(unsent), rtap_len);
		qdf_nbuf_free(unsent);
		return NETDEV_TX_OK;
	}
	cupid_mon_dp_submit_notify(1);
	hdd_err_rl("mon_tx: DP_EXC_SUB vdev=%u freq=%u len=%u mcs=0x%x pream=%u cookie=0x%x rate=%u",
		   adapter->vdev_id, (unsigned)chanfreq, frm_len,
		   exc.mcs_mask, exc.preamble_type, exc.ppdu_cookie,
		   rate_500k);
	return NETDEV_TX_OK;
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

	/* cupid v41/v42 route selection (MUST run before the skb is copied and
	 * freed below; the direct DP path needs the skb itself):
	 * legacy=1  -> hidden cupidinj0 STA + WMI mgmt TX (build-38 route).
	 * legacy=0, dp=1 (default) -> direct DP exception TX on the monitor
	 *                             vdev itself - no hidden vdev, nothing to
	 *                             tear down on stop/mode restore.
	 * legacy=0, dp=0 -> capture-only recovery mode: drop TX, RX keeps
	 *                   working (used to isolate FW instability).
	 */
	if (adapter->device_mode == QDF_MONITOR_MODE &&
	    !cupid_mon_inject_legacy) {
		if (!cupid_mon_inject_dp) {
			kfree_skb(skb);
			return NETDEV_TX_OK;
		}
		return cupid_mon_xmit_dp_exc(skb, adapter, rtap_len, frm_len);
	}

	hdd_err_rl("mon_tx: legacy route (cupidinj0) mon_vdev=%u len=%u rtap=%u",
		   adapter->vdev_id, frm_len, rtap_len);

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

	/* cupid v41: legacy-only route (mon_inject_legacy=1): hidden cupidinj0
	 * STA + WMI mgmt TX. The default direct DP path already returned
	 * above, before this skb copy. Pass monitor vdev_id to wma_tx_packet
	 * so WMA keeps monitor chanfreq/context; WMA routes peerless mgmt TX
	 * to inject vdev via g_cupid_inject_tx_vdev global.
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


# Upgrade: old decl block may miss cupid_mon_inject_legacy forward decl.
# Upgrade: existing source may have decl without default-true initializer or duplicate decl.
if "/* cupid ex18a forward decls" in src:
    _decl_block = src.split("/* cupid ex18a forward decls",1)[1].split("struct hdd_adapter *hdd_open_adapter")[0]
    if "static bool cupid_mon_inject_legacy = true;" not in _decl_block:
        if "static bool cupid_mon_inject_legacy;" in _decl_block:
            src = src.replace(
                "static bool cupid_mon_inject_legacy;",
                "static bool cupid_mon_inject_legacy = true;",
                1)
            print("OK: upgraded cupid_mon_inject_legacy default to true")
        else:
            src = src.replace(
                "/* cupid ex18a forward decls (defs placed near mon ops) */\n",
                "/* cupid ex18a forward decls (defs placed near mon ops) */\n"
                "static bool cupid_mon_inject_legacy = true;\n",
                1)
            print("OK: added missing cupid_mon_inject_legacy forward decl")
    # dedupe accidental duplicate decl line
    dup = "static bool cupid_mon_inject_legacy = true;\nstatic bool cupid_mon_inject_legacy = true;\n"
    if dup in src:
        src = src.replace(dup, "static bool cupid_mon_inject_legacy = true;\n", 1)
        print("OK: deduped cupid_mon_inject_legacy decl")
# Ensure workqueue include present for async inject.
if "#include <linux/workqueue.h>" not in src:
    inc_anchor = '#include <linux/etherdevice.h>'
    if inc_anchor in src:
        src = src.replace(inc_anchor, inc_anchor + '\n#include <linux/workqueue.h>', 1)
        print("OK: added linux/workqueue.h include to wlan_hdd_main.c")

# cupid v41: kernel radiotap iterator + cdp exception TX APIs for the
# direct DP injection path (cdp_tx_send_exc/cdp_soc_set_param live in
# cdp_txrx_cmn.h; DP_SOC_PARAM_MSDU_EXCEPTION_DESC comes with it).
if "#include <net/ieee80211_radiotap.h>" not in src:
    inc_anchor = '#include <linux/etherdevice.h>'
    if inc_anchor in src:
        src = src.replace(
            inc_anchor,
            inc_anchor + '\n#include <net/ieee80211_radiotap.h>\n'
            '#include <asm/unaligned.h>\n'
            '#include "cdp_txrx_cmn.h"',
            1)
        print("OK: added radiotap/unaligned/cdp_txrx_cmn includes to wlan_hdd_main.c")
    else:
        print("WARN: etherdevice include anchor missing; radiotap includes not added")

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
if "/* cupid v41 forward decls" not in src:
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
    decls = """/* cupid v41/v42 forward decls (defs placed near mon ops) */
bool cupid_mon_inject_legacy = true;  /* cupid v44: default = proven cupidinj0 route */
bool cupid_mon_inject_dp = false;     /* cupid v44: direct-DP route is experimental */
bool cupid_mon_inject_rate = false;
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
static void cupid_mon_clear_inject_adapter(void);
static void cupid_mon_forget_inject_adapter(void);
static void cupid_mon_record_adapter(struct hdd_adapter *mon_adapter);
static __maybe_unused void cupid_mon_destroy_inject_adapter(struct hdd_context *hdd_ctx);
QDF_STATUS hdd_stop_adapter(struct hdd_context *hdd_ctx,
			    struct hdd_adapter *adapter);
void hdd_deinit_adapter(struct hdd_context *hdd_ctx,
			struct hdd_adapter *adapter,
			bool rtnl_held);
void hdd_close_adapter(struct hdd_context *hdd_ctx,
		       struct hdd_adapter *adapter,
		       bool rtnl_held);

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
		/* cupid v43: monitor up. Default route = direct DP exception TX on
		 * this monitor vdev (no hidden vdev). Legacy cupidinj0 only when
		 * mon_inject_legacy=1.
		 */
		cupid_mon_record_adapter(adapter);
		if (cupid_mon_inject_legacy) {
			cupid_mon_schedule_inject(adapter);
			hdd_err_rl("cupid_inject: legacy enabled, async create scheduled mon_vdev=%u",
				   adapter->vdev_id);
		} else {
			hdd_err_rl("cupid_inject: legacy off (route=%s) mon_vdev=%u",
				   cupid_mon_inject_dp ? "dp_exc" : "rx_only",
				   adapter->vdev_id);
		}
		/* cupid v43: carrier/queues are netdev-level state and MUST NOT be
		 * gated on vdev_id - at mon_open time the objmgr vdev may not be
		 * attached yet (vdev_id=0xFF), but the TX queues still need to be
		 * started or raw-socket frames get dropped.
		 */
		netif_carrier_on(dev);
		netif_tx_start_all_queues(dev);
		hdd_err("mon_tx: carrier_on + tx_queues_started (vdev=%u mode=%d)",
			adapter->vdev_id, adapter->device_mode);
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
\t\t\t\t\t\tOL_TXRX_PDEV_ID, adapter->vdev_id);
\t\t\t\thdd_err("mon_tx: flow_pool_map vdev=%u pdev=%u st=%d",
\t\t\t\t\t\tadapter->vdev_id, (unsigned)OL_TXRX_PDEV_ID,
\t\t\t\t\t\t__map_st);
\t\t\t}
\t\t} else {
\t\t\thdd_err("mon_tx: vdev not attached yet (vdev=255), "
\t\t\t\t"raw_encap/flow_pool deferred to first TX");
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
		if (cupid_mon_inject_legacy) {
			cupid_mon_schedule_inject(adapter);
			hdd_err_rl("cupid_inject: enabled, async create scheduled mon_vdev=%u",
				   adapter->vdev_id);
		} else {
			hdd_err_rl("cupid_inject: disabled (mon_inject_legacy=0) mon_vdev=%u",
				   adapter->vdev_id);
		}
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
		if (cupid_mon_inject_legacy) {
			cupid_mon_schedule_inject(adapter);
			hdd_err_rl("cupid_inject: enabled, async create scheduled mon_vdev=%u",
				   adapter->vdev_id);
		} else {
			hdd_err_rl("cupid_inject: disabled (mon_inject_legacy=0) mon_vdev=%u",
				   adapter->vdev_id);
		}
		if (adapter->vdev_id != 0xFF) {"""
    if inj_anchor in src:
        src = src.replace(inj_anchor, inj_replace, 1)
        print("OK: upgraded existing __hdd_mon_open with ex18a inject ensure hook")
    elif "cupid_mon_schedule_inject(adapter);" in src and "auto-scheduled inject create" in src:
        print("OK: ex18a async inject hook already present in __hdd_mon_open")
    elif "cupid_mon_record_adapter(adapter);" in src and "write mon_inject_legacy=1 to schedule" in src and "cupid_mon_schedule_inject(adapter);" not in src.split("static int __hdd_mon_open")[1].split("hdd_wlan_start_modules")[0]:
        # Upgrade: old hook only recorded adapter (default off manual). Add auto-schedule.
        old_manual = """		cupid_mon_record_adapter(adapter);
		hdd_err_rl("cupid_inject: monitor up (mon_inject_legacy=%d) mon_vdev=%u; write mon_inject_legacy=1 to schedule",
			   cupid_mon_inject_legacy ? 1 : 0, adapter->vdev_id);"""
        new_auto = """		cupid_mon_record_adapter(adapter);
		if (cupid_mon_inject_legacy) {
			cupid_mon_schedule_inject(adapter);
			hdd_err_rl("cupid_inject: monitor up, auto-scheduled inject create (mon_inject_legacy=1) mon_vdev=%u",
				   adapter->vdev_id);
		} else {
			hdd_err_rl("cupid_inject: monitor up (mon_inject_legacy=0) mon_vdev=%u; write mon_inject_legacy=1 to schedule",
				   adapter->vdev_id);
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
\t\thdd_err_rl("cupid_inject: monitor up (mon_inject_legacy=%d) mon_vdev=%u; write mon_inject_legacy=1 to schedule",
\t\t\t   cupid_mon_inject_legacy ? 1 : 0, adapter->vdev_id);"""
fixed = """\t\tcupid_mon_record_adapter(adapter);
\t\thdd_err_rl("cupid_inject: monitor up (mon_inject_legacy=%d) mon_vdev=%u; write mon_inject_legacy=1 to schedule",
\t\t\t   cupid_mon_inject_legacy ? 1 : 0, adapter->vdev_id);"""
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
        "\t\t\t/* cupid v43: legacy inject STA may still be alive here; its\n"
        "\t\t\t * FW vdev delete during con_mode switch can hang (historical\n"
        "\t\t\t * SSR root cause). Warn loudly so it is not mistaken for a\n"
        "\t\t\t * direct-DP-path failure. */\n"
        "\t\t\tif (g_cupid_inject_tx_vdev != 0xFF)\n"
        "\t\t\t\thdd_err_rl(\"cupid_inject: WARNING cupidinj0 vdev=%u still present; con_mode switch may hang - disable legacy before switching\",\n"
        "\t\t\t\t\t   g_cupid_inject_tx_vdev);\n"
        "\t\t}\n"
        "\t}\n\n"
        + stop_anchor
    )
    hdd_stop_sig = "static int hdd_stop(struct net_device *net_dev)"
    assert src.count(hdd_stop_sig) == 1, "hdd_stop_sig mismatch in wlan_hdd_main.c"
    src = src.replace(hdd_stop_sig,
                      "extern void cupid_mon_helper_stop(void);\n"
                      "extern uint8_t g_cupid_inject_tx_vdev;\n\n" + hdd_stop_sig, 1)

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


# ---------------------------------------------------------------------------
# cupid v45: hdd_stop_present_mode 销毁钩子已恢复（v39 首创、v40 修 anchor
# 未在 CI 命中、v41-v44 删除）。三级 anchor fallback + FW prewipe，
# 接线代码见下方 present-mode teardown 块。
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# cupid v45: destroy hidden inject STA vdev BEFORE hdd_stop_all_adapters on
# con_mode 4->0 restore (present-mode teardown). v39 had this hook but its
# anchor never matched (compiled, never called); v40 regex fixed local match
# yet still WARNed on CI pinned tree; v41-v44 dropped the hook entirely, so
# cupidinj0 always died as orphan -> FW vdev-delete hang / assert on restore.
# Try three anchors in order; any hit wires the destroy call in:
#   R1: exact v40 structure (case + Release wakelock + wake_lock_release)
#   R2: tolerant wakelock match (field name / params may differ on pinned)
#   R3: cleanup_scan_queue + stop_all adjacency inside present-mode
# ---------------------------------------------------------------------------
if "cupid_mon_destroy_inject_adapter(hdd_ctx);" not in src:
    pm_ins_c = (
        '\t\t/* cupid v45: destroy hidden STA inject vdev before mode switch; '
        'avoids orphan cupidinj0 FW vdev-delete hang / assert on restore. */\n'
        '\t\tcupid_mon_destroy_inject_adapter(hdd_ctx);\n\n'
    )
    pm_done = 0
    pm_pat1 = re.compile(
        r'(\tcase QDF_GLOBAL_MONITOR_MODE:\n'
        r'\t\thdd_info\("Release wakelock for monitor mode!"\);\n'
        r'\t\tqdf_wake_lock_release\(&hdd_ctx->monitor_mode_wakelock,\n'
        r'[ \t]*WIFI_POWER_EVENT_WAKELOCK_MONITOR_MODE\);\n)'
    )
    src, pm_n1 = pm_pat1.subn('\\1\n' + pm_ins_c, src, count=1)
    if pm_n1:
        pm_done = 1
    if not pm_done:
        pm_pat2 = re.compile(
            r'(\tcase QDF_GLOBAL_MONITOR_MODE:\n'
            r'[^\n]*Release wakelock for monitor mode[^\n]*\n'
            r'[^\n]*qdf_wake_lock_release\(&hdd_ctx->monitor_mode_wakelock[^\n]*\n'
            r'[ \t]*[^\n]*\n)'
        )
        src, pm_n2 = pm_pat2.subn('\\1\n' + pm_ins_c, src, count=1)
        if pm_n2:
            pm_done = 1
    if not pm_done:
        pm_pat3 = re.compile(
            r'([ \t]*wlan_cfg80211_cleanup_scan_queue\(hdd_ctx->pdev, NULL\);\n'
            r'[ \t]*hdd_stop_all_adapters\(hdd_ctx\);\n)'
        )
        src, pm_n3 = pm_pat3.subn(pm_ins_c + '\\1', src, count=1)
        if pm_n3:
            pm_done = 1
    if pm_done:
        print("OK: wired cupid_mon_destroy_inject_adapter into present-mode teardown")
    else:
        print("WARN: present-mode teardown anchors not found; destroy hook stays unwired")
else:
    print("INFO: present-mode inject destroy already wired")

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
				if (cupid_mon_inject_legacy) {
					cupid_mon_forget_inject_adapter();
					cupid_mon_schedule_inject(adapter);
					hdd_err_rl("cupid_inject: SSR revive scheduled mon_vdev=%u",
						   adapter->vdev_id);
				}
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
			if (cupid_mon_inject_legacy) {
				cupid_mon_forget_inject_adapter();
				cupid_mon_schedule_inject(adapter);
				hdd_err_rl("cupid_inject: SSR revive scheduled mon_vdev=%u",
					   adapter->vdev_id);
			}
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
			if (cupid_mon_inject_legacy) {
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
		 "Route peerless monitor TX via hidden helper vdev (1=on, 0=direct). "
		 "Default off: helper-vdev setup unstable on some cupid FW.");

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
	uint8_t mac_addr[QDF_MAC_ADDR_SIZE];

	uint16_t seq;
	struct cupid_mon_slot slots[CUPID_MON_SLOT_COUNT];
	atomic64_t dp_submitted;
	atomic64_t dp_failed;
	atomic64_t dp_released;
	atomic64_t dp_rel_ok;   /* cupid v42: completion status==0 */
	atomic64_t dp_rel_err;  /* cupid v42: completion status!=0 */
	atomic64_t wmi_submitted;
	atomic64_t wmi_ok;
	atomic64_t wmi_err;
};

static struct cupid_mon_helper_ctx g_cupid_mon;

static int cupid_mon_stats_get(char *buf, const struct kernel_param *kp)
{
	/* cupid v41/v42: HDD globals (same module) - show which TX route is
	 * active for monitor frames. */
	extern bool cupid_mon_inject_legacy;
	extern bool cupid_mon_inject_rate;
	extern bool cupid_mon_inject_dp;

	return scnprintf(buf, PAGE_SIZE,
		"route=%s legacy=%u rate=%u dp=%u "
		"ready=%u helper_vdev=%u mon_vdev=%u freq=%u stopping=%u "
		"dp_sub=%lld dp_fail=%lld dp_rel=%lld dp_ok=%lld dp_err=%lld "
		"wmi_sub=%lld wmi_ok=%lld wmi_err=%lld\n",
		cupid_mon_inject_legacy ? "legacy" :
			(cupid_mon_inject_dp ? "dp_exc" : "rx_only"),
		cupid_mon_inject_legacy ? 1 : 0,
		cupid_mon_inject_rate ? 1 : 0,
		cupid_mon_inject_dp ? 1 : 0,
		READ_ONCE(g_cupid_mon.created),
		READ_ONCE(g_cupid_mon.vdev_id),
		READ_ONCE(g_cupid_mon.owner_mon_vdev_id),
		READ_ONCE(g_cupid_mon.chanfreq),
		READ_ONCE(g_cupid_mon.stopping),
		atomic64_read(&g_cupid_mon.dp_submitted),
		atomic64_read(&g_cupid_mon.dp_failed),
		atomic64_read(&g_cupid_mon.dp_released),
		atomic64_read(&g_cupid_mon.dp_rel_ok),
		atomic64_read(&g_cupid_mon.dp_rel_err),
		atomic64_read(&g_cupid_mon.wmi_submitted),
		atomic64_read(&g_cupid_mon.wmi_ok),
		atomic64_read(&g_cupid_mon.wmi_err));
}

static const struct kernel_param_ops cupid_mon_stats_ops = {
	.get = cupid_mon_stats_get,
};
module_param_cb(mon_stats, &cupid_mon_stats_ops, NULL, 0444);

/* cupid v42: called by the HDD direct DP exception injection path
 * (cupid_mon_xmit_dp_exc) so mon_stats covers the default route too. */
void cupid_mon_dp_submit_notify(int ok);
void cupid_mon_dp_submit_notify(int ok)
{
	if (ok)
		atomic64_inc(&g_cupid_mon.dp_submitted);
	else
		atomic64_inc(&g_cupid_mon.dp_failed);
}

void cupid_mon_dp_release_notify(uint8_t comp_status);
void cupid_mon_dp_release_notify(uint8_t comp_status)
{
	atomic64_inc(&g_cupid_mon.dp_released);
	/* cupid v42: split completion status. dp_rel==ok+err only tells that
	 * descriptors were reclaimed; dp_ok vs dp_err tells whether firmware
	 * reports the frame was actually transmitted (status 0) or
	 * rejected/failed. This is the key signal to tell "TX works" apart
	 * from "TX completes with error" on the direct DP path. */
	if (comp_status == 0) {
		atomic64_inc(&g_cupid_mon.dp_rel_ok);
	} else {
		atomic64_inc(&g_cupid_mon.dp_rel_err);
		wma_err_rl("mon_tx: DP_TX_ERR completion status=%u", comp_status);
	}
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

void cupid_mon_helper_prewipe(uint8_t vdev_id);
void cupid_mon_helper_prewipe(uint8_t vdev_id)
{
	tp_wma_handle wma = cds_get_context(QDF_MODULE_ID_WMA);

	if (!wma || !wma->wmi_handle || vdev_id == 0xFF)
		return;
	/* cupid v45: give firmware a head start on the hidden STA vdev
	 * teardown. The SME-issued WMI_VDEV_DELETE during con_mode restore
	 * times out (~13s) -> SSR on real devices. Sending VDEV_STOP (and a
	 * best-effort VDEV_DOWN) directly puts the FW vdev into idle so the
	 * subsequent delete gets confirmed. Fire-and-forget; FW rejects for
	 * states it dislikes are expected and harmless. */
	wmi_unified_vdev_stop_send(wma->wmi_handle, vdev_id);
	/* cupid v46: v45 used 50ms which was far too short - live-dmesg
	 * evidence shows the FW rsp_timer fires ("DELETE requested, waiting
	 * for STOP response") when DELETE outruns the STOP state machine.
	 * Give firmware real time to finish STOP before DOWN and before the
	 * SME-issued DELETE follows. */
	msleep(300);
	wmi_unified_vdev_down_send(wma->wmi_handle, vdev_id);
	msleep(300);
	wma_err("mon_helper: prewipe vdev=%u stop+down done (300ms waits)", vdev_id);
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

		if (!params.qdf_ctx) {
			status = QDF_STATUS_E_INVAL;
		} else {
			status = wmi_mgmt_unified_cmd_send(wma->wmi_handle,
							   &params);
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
			wma_err_rl("mon_helper: TX_SUB desc=0x%x vdev=%u freq=%u len=%u sub=%lld",
				   desc_id, params.vdev_id, chanfreq,
				   params.frm_len,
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
	unsigned long flags;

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
        "\tif (!peer && iface && iface->vdev && mon_helper_enable &&\n"
        "\t\t\t\t\t    cds_get_conparam() == QDF_GLOBAL_MONITOR_MODE) {\n"
        "\t\t/* Debug/opt-in: hidden helper vdev path.\n"
        "\t\t * DISABLED by default (mon_helper_enable=false) because\n"
        "\t\t * WMI-level helper vdev creation can destabilize FW on this\n"
        "\t\t * device. Enable only for explicit experiments.\n"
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
        "\t\t} else if (iface && iface->vdev &&\n"
        "\t\t\t\t   cds_get_conparam() == QDF_GLOBAL_MONITOR_MODE) {\n"
        "\t\t\tstruct wmi_mgmt_params wmi_p = {0};\n"
        "\t\t\tstruct cupid_mon_slot *slot;\n"
        "\t\t\tunsigned long flags;\n"
        "\t\t\tuint16_t desc_id;\n"
        "\t\t\tuint8_t tx_vdev_id = vdev_id;\n"
        "\t\t\tstruct wlan_objmgr_vdev *tx_vdev = iface->vdev;\n"
        "\t\t\textern uint8_t g_cupid_inject_tx_vdev;\n"
        "\n"
        "\t\t\t/* Prefer hidden STA inject vdev created by HDD (ex18a).\n"
        "\t\t\t * Dynamic channel: monitor iface->ch_freq (never hardcoded).\n"
        "\t\t\t * No sleep here: this path can run in softirq context.\n"
        "\t\t\t */\n"
        "\t\t\t{\n"
        "\t\t\t\tuint8_t __inj = READ_ONCE(g_cupid_inject_tx_vdev);\n"
        "\t\t\t\tif (__inj != 0xFF &&\n"
        "\t\t\t\t    __inj < wma_handle->max_bssid &&\n"
        "\t\t\t\t    wma_handle->interfaces[__inj].vdev) {\n"
        "\t\t\t\t\ttx_vdev_id = __inj;\n"
        "\t\t\t\t\ttx_vdev = wma_handle->interfaces[__inj].vdev;\n"
        "\t\t\t\t} else {\n"
        "\t\t\t\t\twma_err_rl(\"mon_tx: inject vdev not ready, fallback mon_vdev=%u freq=%u (enable mon_inject_legacy/default on and wait after monitor up)\",\n"
        "\t\t\t\t\t\t   vdev_id, mgmt_param.chanfreq);\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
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
        "\t\t} else if (iface && iface->vdev) {\n"
        "\t\t\t/* cupid v47: non-monitor mode (normal STA, con_mode=0) peerless\n"
        "\t\t\t * mgmt TX (auth/probe etc) MUST use the native mgmt_txrx path.\n"
        "\t\t\t * Our tagged WMI injection path bypasses mgmt_txrx completion\n"
        "\t\t\t * bookkeeping and hangs normal association -> connection-time\n"
        "\t\t\t * deadlock/SSR. Restore exact native behavior here so normal\n"
        "\t\t\t * WiFi mode is bit-identical to the stock driver. */\n"
        "\t\t\tstatus = wlan_mgmt_txrx_mgmt_frame_tx(peer,\n"
        "\t\t\t\t\t\t\t      wma_handle->mac_context,\n"
        "\t\t\t\t\t\t\t      (qdf_nbuf_t)tx_frame,\n"
        "\t\t\t\t\t\t\t      NULL,\n"
        "\t\t\t\t\t\t\t      tx_frm_ota_comp_cb,\n"
        "\t\t\t\t\t\t\t      WLAN_UMAC_COMP_MLME,\n"
        "\t\t\t\t\t\t\t      &mgmt_param);\n"
        "\t\t\twma_err_rl(\"mon_tx: NATIVE peerless mgmt tx vdev=%u len=%u st=%d\",\n"
        "\t\t\t\t   vdev_id, frmLen, status);\n"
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
					wma_err_rl("mon_tx: inject vdev not ready, fallback mon_vdev=%u freq=%u (enable mon_inject_legacy/default on and wait after monitor up)",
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

    # Safety: helper-vdev setup crashes on some cupid FW; keep default off.
    # The ex18a hidden STA inject vdev is independent of mon_helper_enable.
    bad_def = (
        "static bool mon_helper_enable = true;\n"
        "module_param(mon_helper_enable, bool, 0644);\n"
        "MODULE_PARM_DESC(mon_helper_enable,\n"
        "\t\t \"Route peerless monitor TX via hidden helper vdev (1=on default, 0=direct).\");"
    )
    good_def = (
        "static bool mon_helper_enable = false;\n"
        "module_param(mon_helper_enable, bool, 0644);\n"
        "MODULE_PARM_DESC(mon_helper_enable,\n"
        "\t\t \"Route peerless monitor TX via hidden helper vdev (1=on, 0=direct). \"\n"
        "\t\t \"Default off: helper-vdev setup unstable on some cupid FW.\");"
    )
    if bad_def in wma_src:
        wma_src = wma_src.replace(bad_def, good_def, 1)
        upgraded = True
        print("OK: restored mon_helper_enable default to false (safety)")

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
            "\tif (!peer && iface && iface->vdev && mon_helper_enable &&\n"
            "\t\t\t\t\t    cds_get_conparam() == QDF_GLOBAL_MONITOR_MODE) {\n"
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
            "\t} else if (!peer && iface && iface->vdev && mon_direct_dp &&\n"
            "\t\t\t\t       cds_get_conparam() == QDF_GLOBAL_MONITOR_MODE) {\n"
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
    # cupid v41: tolerate both the pinned (static) and newer (non-static)
    # dp_tx_desc_release signatures across cmn trees.
    decl_anchor = None
    for cand in ("static void\ndp_tx_desc_release(",
                 "void\ndp_tx_desc_release("):
        if dtx_src.count(cand) == 1:
            decl_anchor = cand
            break
    if decl_anchor is None:
        raise SystemExit("ERROR: dp_tx_desc_release signature not found in dp_tx.c")
    decl_insert = "extern void cupid_mon_dp_release_notify(uint8_t comp_status);\n\n" + decl_anchor
    dtx_src = dtx_src.replace(decl_anchor, decl_insert, 1)

    rel_anchor = "\tdp_tx_desc_free(soc, tx_desc, desc_pool_id);"
    rel_replace = (
        "\tif (tx_desc->flags & DP_TX_DESC_FLAG_TO_FW)\n"
        "\t\tcupid_mon_dp_release_notify(comp_status);\n"
        + rel_anchor
    )
    rel_i = dtx_src.find(decl_anchor)
    rel_j = dtx_src.find(rel_anchor, rel_i)
    if rel_j < 0:
        raise SystemExit("ERROR: dp_tx_desc_free call not found in dp_tx_desc_release")
    dtx_src = dtx_src[:rel_j] + rel_replace + dtx_src[rel_j:]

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
# 4b. Patch dp_tx.c (cupid v41: per-frame injection params on the exception
#     path). dp_tx_add_tx_sniffer_meta_data() zeroes msdu_info->meta_data
#     (the htt_tx_msdu_desc_ext2_t) and sets standalone/host-opaque flags;
#     the new helper layers the optional chanfreq/preamble/mcs/nss/bw/gi/
#     retries overrides from the extended cdp_tx_exception_metadata on top
#     of the same ext2 metadata. host_tx_desc_pool is set for data frames
#     (mirrors the mesh path; FW expects it under TQM-bypass).
# ---------------------------------------------------------------------------
dtx_src = dp_tx_path.read_text()
if "dp_tx_add_injection_metadata" not in dtx_src:
    sniffer_tail = ("\tmsdu_info->exception_fw = 1;\n"
                    "\tmsdu_info->is_tx_sniffer = 1;\n"
                    "}\n")
    inj_helper = (
        "\tmsdu_info->exception_fw = 1;\n"
        "\tmsdu_info->is_tx_sniffer = 1;\n"
        "}\n"
        "\n"
        "/* cupid v41: apply optional per-frame injection TX params carried\n"
        " * in the extended cdp_tx_exception_metadata onto the HTT ext2\n"
        " * metadata consumed by the exception path. Called right after\n"
        " * dp_tx_add_tx_sniffer_meta_data() so the sniffer/standalone flags\n"
        " * set there are preserved.\n"
        " */\n"
        "static void dp_tx_add_injection_metadata(\n"
        "\tstruct dp_tx_msdu_info_s *msdu_info, qdf_nbuf_t nbuf,\n"
        "\tstruct cdp_tx_exception_metadata *tx_exc_metadata)\n"
        "{\n"
        "\tstruct htt_tx_msdu_desc_ext2_t *meta_data =\n"
        "\t\t\t(struct htt_tx_msdu_desc_ext2_t *)&msdu_info->meta_data[0];\n"
        "\tuint8_t fc0 = ((uint8_t *)qdf_nbuf_data(nbuf))[0];\n"
        "\n"
        "\t/* Data frames only: FW expects host_tx_desc_pool when it uses\n"
        "\t * TQM-bypass for data (see htt.h field doc / mesh path).\n"
        "\t */\n"
        "\tif ((fc0 & 0x0C) == 0x08)\n"
        "\t\tmeta_data->host_tx_desc_pool = 1;\n"
        "\n"
        "\tif (tx_exc_metadata->valid_chanfreq && tx_exc_metadata->chanfreq) {\n"
        "\t\tmeta_data->valid_chanfreq = 1;\n"
        "\t\tmeta_data->chanfreq = tx_exc_metadata->chanfreq;\n"
        "\t}\n"
        "\tif (tx_exc_metadata->valid_mcs_mask) {\n"
        "\t\tmeta_data->valid_mcs_mask = 1;\n"
        "\t\tmeta_data->mcs_mask = tx_exc_metadata->mcs_mask;\n"
        "\t}\n"
        "\tif (tx_exc_metadata->valid_nss_mask) {\n"
        "\t\tmeta_data->valid_nss_mask = 1;\n"
        "\t\tmeta_data->nss_mask = tx_exc_metadata->nss_mask;\n"
        "\t}\n"
        "\tif (tx_exc_metadata->valid_preamble) {\n"
        "\t\tmeta_data->valid_preamble_type = 1;\n"
        "\t\tmeta_data->pream_type = tx_exc_metadata->preamble_type;\n"
        "\t}\n"
        "\tif (tx_exc_metadata->valid_bw_info) {\n"
        "\t\tmeta_data->valid_bw_info = 1;\n"
        "\t\tmeta_data->bw_mask = tx_exc_metadata->bw_mask;\n"
        "\t\tmeta_data->dyn_bw = 0;\n"
        "\t}\n"
        "\tif (tx_exc_metadata->valid_gi) {\n"
        "\t\tmeta_data->valid_guard_interval = 1;\n"
        "\t\tmeta_data->guard_interval = tx_exc_metadata->guard_interval;\n"
        "\t}\n"
        "\tif (tx_exc_metadata->valid_retries) {\n"
        "\t\tmeta_data->valid_retries = 1;\n"
        "\t\tmeta_data->retry_limit = tx_exc_metadata->retry_limit;\n"
        "\t}\n"
        "}\n"
    )
    call_pat = re.compile(
        r'(dp_tx_add_tx_sniffer_meta_data\(vdev, &msdu_info,[^;]*?\);)')
    if dtx_src.count(sniffer_tail) == 1 and call_pat.search(dtx_src):
        dtx_src = dtx_src.replace(sniffer_tail, inj_helper, 1)
        dtx_src = call_pat.sub(
            '\\1\n'
            '\t\t/* cupid v41: apply optional per-frame injection TX params */\n'
            '\t\tdp_tx_add_injection_metadata(&msdu_info, nbuf,\n'
            '\t\t\t\t\t     tx_exc_metadata);',
            dtx_src, count=1)
        dp_tx_path.write_text(dtx_src)
        print("OK: patched dp_tx.c (dp_tx_add_injection_metadata + exception call)")
    else:
        print("WARN: dp_tx.c sniffer anchors not found; per-frame rate params "
              "not wired (basic raw injection via ext2 sniffer meta still works)")
else:
    print("INFO: dp_tx_add_injection_metadata already present in dp_tx.c")

# ---------------------------------------------------------------------------
# 4c. Patch cdp_txrx_cmn_struct.h (cupid v41: extend
#     cdp_tx_exception_metadata with optional injection TX overrides).
# ---------------------------------------------------------------------------
cmn_src = cmn_struct_path.read_text()
if "cupid v41" not in cmn_src:
    struct_head = "struct cdp_tx_exception_metadata {"
    i = cmn_src.find(struct_head)
    j = cmn_src.find("ppdu_cookie;", i) if i >= 0 else -1
    k = cmn_src.find("\n", j) if j >= 0 else -1
    if k >= 0:
        insert_text = (
            "\t/* cupid v41: optional per-frame injection TX overrides. Every\n"
            "\t * field is optional: set the matching valid_* bit, otherwise\n"
            "\t * the firmware default (vdev context / rate adaptation)\n"
            "\t * applies. Field names and semantics mirror struct\n"
            "\t * htt_tx_msdu_desc_ext2_t.\n"
            "\t */\n"
            "\tuint32_t valid_chanfreq :1,\n"
            "\t\t valid_preamble  :1,\n"
            "\t\t valid_mcs_mask  :1,\n"
            "\t\t valid_nss_mask  :1,\n"
            "\t\t valid_bw_info   :1,\n"
            "\t\t valid_gi        :1,\n"
            "\t\t valid_retries   :1,\n"
            "\t\t rsvd_cupid      :25;\n"
            "\tuint8_t  preamble_type; /* htt_tx_ext2_preamble_type_t */\n"
            "\tuint16_t mcs_mask;      /* bit mask, see htt.h ext2 mcs_mask */\n"
            "\tuint8_t  nss_mask;\n"
            "\tuint8_t  bw_mask;       /* HTT_TX_MSDU_EXT2_DESC_BW_* bits */\n"
            "\tuint8_t  guard_interval;\n"
            "\tuint8_t  retry_limit;   /* max transmissions incl. initial */\n"
            "\tuint16_t chanfreq;      /* MHz */\n"
        )
        cmn_src = cmn_src[:k + 1] + insert_text + cmn_src[k + 1:]
        cmn_struct_path.write_text(cmn_src)
        print("OK: extended cdp_tx_exception_metadata (cupid v41 fields)")
    else:
        print("WARN: cdp_tx_exception_metadata not found; "
              "per-frame injection TX params unavailable")
else:
    print("INFO: cdp_tx_exception_metadata already extended (cupid v41)")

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

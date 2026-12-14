# DiskWatch

极简、超低开销的 macOS 24/7 刷盘监测工具（Rust 单二进制 ~722 KB，常驻内存 ~4 MB，自身几乎不写盘）。

## 它干 4 件事

1. **后台默默记账**（`diskwatch start`）：24 小时记录每个 App 写了多少 GB，短命子进程退出了也不漏算。
2. **超标自动弹窗**：写盘超过 JSON 阈值立刻弹 Mac 系统通知，并自动抓出正在写的文件。
3. **一键查账**（`diskwatch report` / `diskwatch watch` / `diskwatch smart`）：看过去 1h/24h 谁写得最多，以及 SSD 真实总写入量。
4. **一键抓文件 & 判病因**（`diskwatch inspect <App>`）：免 root 查正在改哪些文件，自动标出全量重写（`FULL_REWRITE`）、空转覆写（`IDLE_ATOMIC_CHURN`）、WAL 死循环（`WAL_LOOP`）、小块写放大（`FSYNC_AMPLIFICATION`）。

## 安装

### 方式一：Homebrew（推荐）

```bash
brew install boolean93/tap/diskwatch
diskwatch start
```

### 方式二：一键脚本（免编译）

```bash
curl -fsSL https://raw.githubusercontent.com/boolean93/diskwatch/main/install.sh | sh
diskwatch start
```

### 方式三：源码编译

```bash
git clone https://github.com/boolean93/diskwatch.git
cd diskwatch
cargo install --path .
diskwatch start
```

---

## 常用命令

```bash
diskwatch start                  # 安装并启动 24/7 开机后台监控
diskwatch status                 # 查看后台运行状态
diskwatch stop                   # 停止并卸载后台服务

diskwatch report                 # 看过去 24h 写盘总榜 + SSD 总写入
diskwatch report -w 1h           # 看过去 1h
diskwatch watch                  # 实时刷盘速率看板
diskwatch top --by-group         # 看当前存活进程累计排行
diskwatch smart                  # 看硬盘开机写入总账与 SMART 寿命

diskwatch inspect WeChat -s 6    # 免 root 查正在写哪些文件 + 诊断病症
sudo diskwatch trace Tabbit      # 内核级精确统计每个文件写了多少字节
diskwatch alerts                 # 看历史刷盘告警

diskwatch config                 # 查看 JSON 阈值配置与路径
diskwatch config reset           # 重置为默认配置
```

---

## JSON 配置（热加载）

路径：`~/.config/diskwatch/config.json`（改完保存后，守护进程 **5 秒内自动生效**，无需重启）：

```json
{
  "poll_interval_sec": 5,
  "flush_interval_sec": 300,
  "retention_hours": 24,
  "thresholds": {
    "burst_1m_mib": 50.0,
    "sustained_15m_mib": 200.0,
    "daily_projected_gib": 20.0,
    "write_amplification_ratio": 1.5
  },
  "alerts": {
    "enabled": true,
    "macos_notification": true,
    "cooldown_sec": 900,
    "auto_inspect_on_alert": true,
    "auto_inspect_sec": 3,
    "ignore_groups": []
  }
}
```

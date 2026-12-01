# 在 Termux / Android 上使用乾坤圈

本文档面向 **Termux**（Android 上的终端环境），也适用于 Andronix、UserLAnd 等衍生环境。

---

## 1. 为什么现在能跑在手机上

| 以前的坑 | 现在的做法 |
|:---|:---|
| CVE 数据库依赖 `mattn/go-sqlite3`（CGO），Termux 上必须装 clang，Release 里 `CGO_ENABLED=0` 的二进制一开库就报错 | 换成纯 Go 的 `modernc.org/sqlite`，`CGO_ENABLED=0` 也能完整支持 CVE 检测 |
| 数据库写死在 `database/cve_data.db`，在任意目录运行都会乱建目录 | 数据目录自动适配 Termux：`$PREFIX/var/lib/qiankunquan` |
| 无法交叉编译 Android 版本 | CI 产出 `android-arm64` / `android-arm`，本地 `make release` 同样可以 |
| 版本/环境不可见，手机上出问题难排查 | `qiankunquan env` 一目了然 |

---

## 2. 安装

### 方式一：在 Termux 内从源码编译（推荐）

```bash
pkg update -y
pkg install -y golang git
git clone https://github.com/ctkqiang/QianKunQuan.git
cd QianKunQuan
./scripts/install-termux.sh
```

脚本会：
1. 检测 `$PREFIX` 是否为 Termux；
2. 缺失时自动 `pkg install golang git`；
3. 编译并安装到 `$PREFIX/bin/qiankunquan`（可直接在任意目录执行）；
4. 最后执行一次 `qiankunquan env` 做自检。

> **为什么推荐源码编译**：Termux 的 Go 工具链对 Android 的
> `resolv.conf` 做过适配，域名解析开箱可用；Release 里的 `android-arm64`
> 是上游 Go 编译的，Android 通常没有 `/etc/resolv.conf`，域名解析可能失败。
> 当前版本已内置 DNS 回退（见 5.2），但源码编译仍然最稳。

### 方式二：下载 Release 二进制

```bash
pkg install -y curl
curl -L -o $PREFIX/bin/qiankunquan \
  https://github.com/ctkqiang/QianKunQuan/releases/latest/download/QianKunQuan-android-arm64
chmod +x $PREFIX/bin/qiankunquan
qiankunquan env
```

32 位设备请改用 `QianKunQuan-linux-armv7`（静态二进制），
或直接用第 2 节方式一在 Termux 内源码编译 —— Go 的 `android/arm`
目标强制外部链接，CI 无法在关闭 cgo 的情况下产出 32 位 Android 包。

### 方式三：自己在电脑上交叉编译

```bash
make release
# 产物: dist/qiankunquan-<version>-android-arm64
adb push dist/qiankunquan-*-android-arm64 /sdcard/Download/
# Termux 中:
cp ~/storage/downloads/qiankunquan-*-android-arm64 $PREFIX/bin/qiankunquan
chmod +x $PREFIX/bin/qiankunquan
```

---

## 3. 数据目录与存储

```bash
qiankunquan env          # 查看最终路径与来源
qiankunquan env -f json  # 便于脚本处理
```

解析优先级：

1. `--data-dir <路径>`
2. `$QIANXUNQUAN_DATA_DIR`
3. Termux：`$PREFIX/var/lib/qiankunquan`（默认，内部存储，不占共享空间）
4. `$XDG_DATA_HOME/qiankunquan`
5. `~/.local/share/qiankunquan`
6. 兜底：`./.qiankunquan`

想放到共享存储（方便文件管理器查看）：

```bash
termux-setup-storage           # 授权后会出现 ~/storage/shared
qiankunquan update --data-dir ~/storage/shared/qkq-data
qiankunquan scan -t 127.0.0.1 -p top100 --data-dir ~/storage/shared/qkq-data
```

> Android 11+ 对 `/sdcard` 根目录有分区存储限制，建议只用
> `~/storage/shared/Download`、`~/storage/shared/Documents` 等目录。
> 或者直接 `export QIANXUNQUAN_DATA_DIR=~/storage/shared/qkq-data` 一次性设置。

---

## 4. 手机端参数建议

手机 CPU/内存有限，默认 200-300 线程容易发热降频：

```bash
# 快速扫描 Top100（推荐日常使用）
qiankunquan scan -t 192.168.1.10 -p top100 -m fast -th 100

# 省电/隐蔽：低线程 + 长超时
qiankunquan scan -t 192.168.1.0/28 -p 22,80,443 -m sneaky

# 全端口只建议对单个目标、且插着电源时使用
qiankunquan scan -t 192.168.1.10 -p full -th 300 -T 2
```

小技巧：

```bash
termux-wake-lock     # 扫描期间防止休眠中断
# ... 扫描结束
termux-wake-unlock
```

- `-m fast` = 超时 2s / 500 线程，`-m sneaky` = 8s / 10 线程，
  显式 `-T`、`-th` 会覆盖模式预设。
- 手机分辨率小，报告建议直接生成 markdown 后用 Termux 的 `less` 看，
  或拷到共享存储用浏览器打开 HTML：

  ```bash
  qiankunquan full -t 192.168.1.10 -o ~/storage/shared/Download/report.html
  ```

---

## 5. 常见问题

### 5.1 报错 `Binary was compiled with 'CGO_ENABLED=0' ... stub`

这是 **2.0 之前**的旧二进制（依赖 `mattn/go-sqlite3`）。升级到当前版本即可：
CVE 数据库已经换成纯 Go 驱动，不再依赖 CGO。

```bash
qiankunquan --version   # 确认版本与构建信息
```

### 5.2 域名解析失败 / 扫描结果全是“关闭”

先看 `env` 里的 DNS 配置：

```bash
qiankunquan env | grep -E "DNS|数据目录"
```

当前版本的解析顺序：

1. 系统解析（Go 的 `net.LookupHost`）；
2. 系统失败时，依次尝试 `$QIANXUNQUAN_RESOLV_CONF`、
   `$PREFIX/etc/resolv.conf`、`/etc/resolv.conf` 中的 `nameserver`，
   用纯 Go 解析器重试；
3. 备用解析成功后，扫描直接用解析到的 IP，结果里仍显示域名。

如果两步都失败，日志会给出 `DNS 解析失败 ...` 警告。手动补一个 DNS 配置：

```bash
# 查看 Android 实际使用的 DNS
getprop | grep -i dns

# 写进 Termux 的 resolv.conf（推荐填写上面查到的 DNS 或公共 DNS）
mkdir -p $PREFIX/etc
echo 'nameserver 223.5.5.5' > $PREFIX/etc/resolv.conf
echo 'nameserver 1.1.1.1'   >> $PREFIX/etc/resolv.conf

qiankunquan scan -t example.com -p top100 -v
```

也可以显式指定配置文件：

```bash
QIANXUNQUAN_RESOLV_CONF=/sdcard/Download/resolv.conf \
  qiankunquan scan -t example.com -p top100
```

仍然不行时，用 IP 目标先验证工具本身：

```bash
qiankunquan scan -t 223.5.5.5 -p 53 -T 3
```

### 5.3 数据写到了哪里？为什么 CVE 一直为空？

```bash
qiankunquan env               # 看 data_dir / database_path
qiankunquan update            # 拉取 NVD 数据（需要能访问外网）
qiankunquan update --proxy http://127.0.0.1:7890   # 有代理时
```

首次运行时数据库会自动建表，`env` 里 `database_exists=false` 属于正常。

### 5.4 存储空间

```bash
du -sh $PREFIX/var/lib/qiankunquan   # 数据库与 feed 缓存
rm -rf $PREFIX/var/lib/qiankunquan/feeds   # 清理已下载的 feed 压缩包
```

### 5.5 想彻底卸载

```bash
rm $PREFIX/bin/qiankunquan
rm -rf $PREFIX/var/lib/qiankunquan
rm -rf ~/.local/src/QianKunQuan
```

---

## 6. 自检清单

```bash
qiankunquan env                 # 版本、平台、Termux、数据目录、数据库
qiankunquan scan -t 127.0.0.1 -p 22 -T 1   # 本机回环应能出结果
qiankunquan vuln -s redis       # 内置漏洞库不依赖网络
```

三项都正常，就说明安装完成。

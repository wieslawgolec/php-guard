# php-guard — PHP 安全防护扩展

**版本 0.0.4-alpha**
**作者：** Wieslaw Golec (wieslawgolec@crazysales.com.au)  
**仓库：** https://github.com/wieslawgolec/php-guard  
**APT 仓库：** https://github.com/wieslawgolec/php-guard-apt  
**许可证：** MIT

**php-guard** 是一个 PHP 扩展，用于钩住一组危险函数和 `eval()`，记录每次调用，并可按配置的 POSIX 扩展正则表达式规则选择性地阻止这些调用。

支持 PHP 7.0 至 8.7（含当前 git master）。

## 目录

1. [概述](#概述)
2. [支持的 PHP 版本](#支持的-php-版本)
3. [功能特性](#功能特性)
4. [安装](#安装)
5. [配置](#配置)
6. [目录策略](#目录策略)
7. [规则与白名单格式](#规则与白名单格式)
8. [日志格式](#日志格式)
9. [企业微信通知器](#企业微信通知器)
10. [性能](#性能)
11. [安全注意事项](#安全注意事项)
12. [已知限制](#已知限制)
13. [设计说明](#设计说明)

## 概述

php-guard 拦截以下内部函数：

- `exec`、`system`、`shell_exec`、`passthru`
- `proc_open`、`popen`、`pcntl_exec`
- `putenv`、`dl`、`assert`
- `mail`、`mb_send_mail`（第 5 参数的 sendmail 参数注入；`mb_send_mail` 在 mbstring 于 guard 之后加载时，于首个请求惰性钩住）
- `imap_open`（仅在加载了 `imap` 扩展时存在；其 mailbox 参数会传入 c-client，后者可能将其交给 `rsh`/`ssh` — CVE-2018-19518。当 `imap` 已加载时钩子在启动时安装，否则在每次请求时重试，与 `mb_send_mail` 相同）
- `eval()`（通过 `zend_compile_string` 钩子）

每次调用都会记录详细日志。根据配置的模式（及匹配的目录策略）可以：

- **none** / **disabled** — 扩展有效关闭
- **log** — 仅记录调用
- **block_all** — 阻止所有被钩住的函数（无条件，在任何正则之前）
- **block_pattern** — 仅阻止参数匹配规则的调用（支持白名单覆盖）

模块名称为 `guard`。共享对象安装为 `guard.so`。INI 指令以 `guard.` 为前缀。用户空间函数为 `guard_reload()`（默认禁用）。

## 支持的 PHP 版本

| 版本范围          | `zend_compile_string` 签名                                 | 说明                     |
|-------------------|------------------------------------------------------------|--------------------------|
| 7.0 – 7.4         | `(zval *, char *)`                                         | 完整支持，ZTS 感知       |
| 8.0 – 8.1         | `(zend_string *, const char *)`                            | 完整支持                 |
| 8.2 – 8.7 (master)| `(zend_string *, const char *, zend_compile_position)`     | 签名相同，无需修改代码   |

扩展已针对 8.6（当前 GA）和 8.7 git master 进行测试。CI 矩阵在 7.0 至 8.7 的每个版本上以 **NTS 和 ZTS 两种构建**分别构建并运行功能测试套件（`phpts: ts` 选择 setup-php 的线程安全构建；构建后的 `PHP_ZTS` 断言确保每个 ZTS 行确实运行线程化 SAPI）。

## 功能特性

- 钩住列出的危险函数和 `eval()`，包括 `mail()`/`mb_send_mail()`（它们的第 5 参数是 sendmail 参数注入向量，也是 `putenv()`/`LD_PRELOAD` 链的接收者）以及 `imap_open()`（CVE-2018-19518；只要加载了 `imap` 扩展即被钩住）。
- 三种主要运行模式外加显式 `none`/`disabled` 状态。
- 通过 `policy.d/` 实现目录策略（INI 风格文件按路径前缀覆盖模式和 allow-log；最长匹配优先）。
- 扩展的规则/白名单语法：可选 `field=pattern` 条件（`file`、`backtrace_file`、`header`、`header.<Name>`、`user_agent`），支持 glob 通配符和引号包裹的值；条件之间为 AND；经典两字段规则完全兼容。
- **Shell 归一化匹配**：对进程执行类函数（`exec`、`system`、`shell_exec`、`passthru`、`proc_open`、`popen`、`pcntl_exec`），规则同时针对归一化后的参数副本求值（剥离引号、解码 `\x`/八进制及 `$'…'` ANSI-C 转义、将 `${IFS}`/`$IFS` 展开为空格、折叠未引用的换行/制表符），并在命令链包含解码器时解码编码的载荷 — `base64`/`base32`/十六进制（`xxd -r`）、嵌套层、gzip/zlib 数据块（zlib 构建）、`rev`，以及 `python -c` / `perl -e` / `php -r` 单行代码中的载荷。
- **有界数组渲染**：数组参数渲染为 `[elem1 elem2 …]`（内联字符串/整数，最多 8 个元素，嵌套深度 1），使 `proc_open(['/bin/sh','-c',$cmd])` 和 `pcntl_exec` 的 argv 对规则可见。字符串键渲染为 `key=value`，因此诸如 `proc_open($cmd, $spec, $pipes, $cwd, ['LD_PRELOAD' => $path])` 的环境变量映射对规则可见（此前变量名位于键中，永远无法被匹配）。
- 每请求日志行数上限（`guard.max_log_lines_per_request`，默认 1000）；达到上限后发出一个 `TRUNCATED` 行，后续行被抑制。
- 日志文件大小上限（`guard.max_log_size`，默认 104857600 = 100 MiB）；超过上限后跳过写入并发出一次警告，直到文件被轮转。
- 参数长度上限（`guard.max_arg_length`，默认 65536 = 64 KiB）：限定用于正则匹配和日志记录的字符串；在阻断模式下超限捕获会以合成规则 `(oversize_args)` 阻断（fail-closed），日志中的截断捕获带有显式的 ` ...[guard:TRUNCATED]` 标记。
- 当 `guard.backtrace=1` 或 `guard.backtrace_log=1` 且 SAPI 为 `cli`/`phpdbg` 时，日志行附带 CLI 上下文（`[cli:user=…,script=…,parent=…]`）。
- `guard_reload()` 由 `guard.allow_runtime_reload` 控制（默认 `0`）。
- 启动警告：当 `ffi.enable=true`（`FFI::cdef()` 可绕过钩子）、加载了 `imap` 扩展（`imap_open()` 已被钩住，但其 mailbox 参数是已知的 RCE 向量 — 警告要求用规则或目录策略覆盖它）、加载了 `mailparse`（属于 `sendmail`/`LD_PRELOAD` 攻击面）时；另有一条提示指出 `block_pattern` 是尽力而为的拒绝列表，以及当 `block_pattern` 在 `empty_rules_action=allow` 且无可用规则下运行时的警告（此时所有被钩住的调用都会被放行）。
- `guard.empty_rules_action`（`allow` / `block` / `log`）控制无可用规则时的行为（**默认 `block`** — fail-closed）。
- 可选的独立允许日志文件。
- 规则文件 mtime 变化时自动重新加载（在 RINIT 中检查；若设置了可选的 `guard.reload_interval` 节流，则每个 worker 最多每该秒数检查一次 — 此时干净请求的 `RINIT` 不产生任何 guard 系统调用）。
- 规则、白名单与策略文件的加固加载：`O_NOFOLLOW`、按 `guard.policy_owner` / `guard.policy_group` 校验属主/属组、拒绝全局可写及非普通文件、4 MiB 大小上限。`guard.policy_dir` **目录本身**也接受相同的属主/属组与全局可写检查（在共享主机上，全局可写的策略目录会允许在加载过程中替换文件）；目录缺失时静默跳过。
- 目录策略理解与 `php.ini` 相同的 `guard.mode` 词汇 — `log`、`block_all`、`block_pattern`、`none` / `disabled`。
- 小规则集快速路径；≥ 200 条规则时使用哈希索引。单条 `*`（任意函数）规则不再禁用索引：通配规则保存在一个小型的旁路列表中，在哈希查找之后遍历。
- ZTS 构建下的规则访问线程安全（互斥锁保护；线程间共享的标志为 C11 原子量）。
- 额外的进程级互斥锁用于序列化日志写入。
- 日志字段转义（`\n`、`\r`、`\t`、`\\`、`|`、`\0`、`<`、`>`、`?`，以及其他所有 C0 控制字符和 DEL 均写作 `\xNN`），因此精心构造的参数既无法伪造日志行，也无法向 `tail -f`/`less`/`journalctl` 注入终端转义序列。
- `guard.log_request_vars=1`：BLOCK 行捕获 `$_GET`/`$_POST`/`$_COOKIE`；形似机密的键在值到达日志**之前**即被脱敏 — 替换为描述该值形态的 POSIX ERE（`password=[a-z0-9]{7}`），可直接粘贴进白名单规则。
- `guard.redact_putenv`（默认开启）：变量名形似机密的 `putenv()` 参数在日志中以同样的 ERE 形态替代其值（`SECRET=[A-Za-z0-9]{6}`）；规则匹配始终看到原始参数。
- `guard.backtrace_log=1`（每条被记录行附带帧列表）、`include`/`require`（`guard.include_hook=1`）与 `error_log()`（`guard.error_log_hook=1`）的仅日志可见性钩子、ISO-8601 UTC 毫秒时间戳，以及跨主机、跨启动唯一的 `request_id`。
- `guard.log_channel=file|syslog|both`：BLOCK 事件可额外（或独占地）发送到 syslog；当没有 syslog 守护进程监听 `/dev/log` 时会发出一次性警告，因此配置错误的通道不会静默丢失事件。
- 正则编译失败时发出警告（规则被忽略）。
- 可选企业微信 Webhook 通知器（支持去重、批量、限流、来源标注 `src: …`、机密值脱敏 exfil guard 与 webhook 主机白名单）。
- 默认规则路径：`/etc/php-guard/<PHP_MAJOR.MINOR>/rules.conf`
- 默认白名单路径：`/etc/php-guard/<PHP_MAJOR.MINOR>/whitelist.conf`
- 默认策略目录：`/etc/php-guard/<PHP_MAJOR.MINOR>/policy.d`
- 默认日志路径：`/var/log/php-<PHP_MAJOR.MINOR>-guard.log`

## 安装

### APT 仓库（推荐）

- **仓库 URL：** https://wieslawgolec.github.io/php-guard-apt
- **签名密钥：** https://wieslawgolec.github.io/php-guard-apt/KEY.gpg
- **包名：** `phpX.Y-guard`（例如 `php8.6-guard`）— 提供虚拟包 `php-guard`
- 支持 Ubuntu：20.04 (`focal`)、22.04 (`jammy`)、24.04 (`noble`)、26.04 (`resolute`)

> **Ubuntu 20.04 (focal)：** 目前已没有任何 apt 仓库为 focal 发布新版
> PHP（ondrej/sury 仓库于 2025 年 6 月停止发布），因此 focal 软件包由
> php-guard 仓库中的 `tools/build-php-source.sh` 从 php.net 官方源码
> 构建。软件包依然把 `guard.so` 安装到与其他版本相同的
> `/usr/lib/php/<ABI>/` 目录，因此可与 Ubuntu 官方源的 focal
> `php7.4` 或任何从源码构建的 PHP 配合使用——详见
> [APT-INSTALL.md](APT-INSTALL.md)。

包由 `tools/package.sh` 生成（每个 PHP 版本一个二进制包）。无 `php-guard-common`。

#### 快速安装

```bash
sudo bash -c '
set -e
REPO_URL="https://wieslawgolec.github.io/php-guard-apt"
KEYRING="/usr/share/keyrings/php-guard.gpg"
LIST="/etc/apt/sources.list.d/php-guard.list"

. /etc/os-release
SUITE="${VERSION_CODENAME}"
ARCH="$(dpkg --print-architecture)"

mkdir -p /usr/share/keyrings
curl -fsSL "${REPO_URL}/KEY.gpg" | gpg --dearmor -o "${KEYRING}"
chmod 0644 "${KEYRING}"

echo "deb [signed-by=${KEYRING} arch=${ARCH}] ${REPO_URL} ${SUITE} main" > "${LIST}"

apt-get update
'
sudo apt-get install php8.6-guard
```

安装后重启 PHP-FPM。如使用目录策略：

```bash
sudo mkdir -p /etc/php-guard/8.6/policy.d
sudo chown root:root /etc/php-guard/8.6/policy.d
sudo chmod 0755 /etc/php-guard/8.6/policy.d
```

**软件包安装的内容：**

- `guard.so`，安装到 PHP 扩展目录
- `guard.ini`（`extension=guard.so`），安装到 `/etc/php/<版本>/mods-available/`
- 示例 `rules.conf`，安装到 `/etc/php-guard/<版本>/rules.conf`
- 默认 `whitelist.conf`，安装到 `/etc/php-guard/<版本>/whitelist.conf`（无激活条目 — fail-closed）
- logrotate 配置片段，安装到 `/etc/logrotate.d/php<版本>-guard`（每日轮转，保留 14 份，压缩；如运行 PHP-FPM 请取消 `postrotate` 钩子的注释）
- fail2ban 过滤器，安装到 `/etc/fail2ban/filter.d/php<版本>-guard.conf`（按版本安装，如同 logrotate 片段；可用于封禁产生 BLOCK 事件的主机 — 参见"syslog 通道与 fail2ban"）
- 企业微信通知器材料，位于 `/usr/share/php-guard/<版本>/`（`guard-notifier.py`、模板化的 `notifier.env.example`、`php<版本>-guard-webhook-notifier.service` 单元以及 `install-notifier.sh`）— 在运行安装器之前，`/etc` 中不会出现任何与通知器相关的内容，也不会启用任何服务；参见[以 systemd 服务安装](#以-systemd-服务安装ubuntu-软件包)
- postinst 通过 `phpenmod` 为所有 SAPI 启用模块
- prerm 通过 `phpdismod` 禁用模块

软件包在 `/etc` 下提供的每个文件（`guard.ini`、`rules.conf`、`whitelist.conf`、logrotate 片段和 fail2ban 过滤器）都注册为 dpkg **conffile**，因此软件包升级绝不会静默替换已编辑的配置：未修改的文件就地更新，已修改的文件会得到 dpkg 的标准提示（默认保留你的版本），非交互式升级则保留你的文件并将新的默认版本保存为 `<file>.dpkg-dist`。详见 [APT 指南](APT-INSTALL.md#configuration-files-survive-upgrades)。

默认 `guard.mode=log` 安全。生产 `block_pattern` 的默认 `guard.empty_rules_action=block` 已是 fail-closed。详见 [安全注意事项](#安全注意事项)。

### 从源码构建

```bash
phpize
./configure --enable-guard
make -j"$(nproc)"
sudo make install
```

或使用 `build.sh`。安装 `guard.so` 并通过 `phpenmod` 启用。

`./configure` 会在构建开始前验证平台要求：

- **必须有** `pthread.h` 和可用的 `pthread_mutex_lock`（日志写入锁在所有构建中都使用，不限于 ZTS）；仅当 libc 自身不提供该符号时才添加 `-lpthread`（glibc ≥ 2.34 自带）。
- 探测 `sys/random.h` / `sys/syscall.h`：当 `getrandom(2)` 路径无法编译时，configure 会警告 `request_id` 将改用 `/dev/urandom`，而不是等到稍后才失败。
- 自动检测 `zlib.h` / `libz`（`--enable-guard-zlib`）：存在时，shell 归一化器可以解压 gzip/zlib 载荷（`base64 -d | gunzip`）；不存在时 — 或使用 `--disable-guard-zlib` — 压缩载荷保持编码状态，其余所有解码器不受影响（`php -i` 显示 `Payload inflate`）。与 PCRE2 一样，它使用的是 PHP 自身在发行版构建中已经链接的共享 libz。

#### 源码结构

| 文件 | 内容 |
|------|------|
| `guard.c` | 模块入口、INI 表、函数钩子、`guard_check_block()`、`request_id` |
| `guard_log.c` | 字段转义、日志文件与 syslog 写入器、请求变量捕获及机密脱敏 |
| `guard_policy.c` | 加固的文件打开、目录策略、策略文件的 INI 解析 |
| `guard_rules.c` | 规则语法、加载、索引与匹配 |
| `guard_internal.h`（以及每个模块各一个头文件） | 共享类型、全局变量与原型 |

`config.m4`、`build.sh` 和 `tools/package.sh` 会构建并打包全部四个源文件。

#### 开发流程

每个克隆执行一次 `make hooks`：它将 `git config core.hooksPath` 指向 `.githooks`，此后每次提交都会运行 `.githooks/pre-commit`，用 `clang-format`（样式见 `.clang-format`）格式化已暂存的 `.c`/`.h` 文件中**被修改的行**并重新暂存。未被改动的代码永远不会被重新格式化，钩子只读取已暂存的内容，缺少 `clang-format` 时仅发出警告而不会导致提交失败（设置 `GUARD_STRICT_FORMAT=1` 可使其失败）。

## 配置

### php.ini

```ini
extension=guard.so

guard.log_file=/var/log/php-8.6-guard.log
guard.rules_file=/etc/php-guard/8.6/rules.conf
guard.whitelist_file=/etc/php-guard/8.6/whitelist.conf
guard.allow_log_file=
guard.policy_dir=/etc/php-guard/8.6/policy.d
guard.policy_owner=root
guard.policy_group=root
guard.mode=log
guard.backtrace=0
guard.backtrace_log=0
guard.empty_rules_action=block
guard.allow_runtime_reload=0
guard.max_log_lines_per_request=1000
guard.max_log_size=104857600
guard.max_arg_length=65536
guard.include_hook=0
guard.error_log_hook=0
guard.log_request_vars=0
guard.redact_putenv=1
guard.log_channel=file
guard.log_format=text
guard.include_filter=
guard.test_rule=
guard.incoming_request_id_header=
guard.log_buffer=0
guard.log_buffer_size=65536
guard.reload_interval=0
```

所有设置为 `PHP_INI_SYSTEM`。目录级覆盖通过策略文件实现。

默认值：

- `guard.log_file` → `/var/log/php-<PHP_MAJOR.MINOR>-guard.log`
- `guard.rules_file` → `/etc/php-guard/<PHP_MAJOR.MINOR>/rules.conf`
- `guard.whitelist_file` → `/etc/php-guard/<PHP_MAJOR.MINOR>/whitelist.conf`
- `guard.policy_dir` → `/etc/php-guard/<PHP_MAJOR.MINOR>/policy.d`
- `guard.policy_owner` / `guard.policy_group` → `root`
- `guard.mode` → `log`
- `guard.backtrace` → `0`（BLOCK 行上的帧列表）
- `guard.backtrace_log` → `0`（每条被记录行上的帧列表 — `mode=log` 部署的"狩猎模式"）
- `guard.empty_rules_action` → `block`
- `guard.allow_runtime_reload` → `0`（禁用）
- `guard.max_log_lines_per_request` → `1000`
- `guard.max_log_size` → `104857600`（100 MiB）
- `guard.max_arg_length` → `65536`（64 KiB）
- `guard.include_hook` → `0`（关闭；`1` 启用 include/require 的仅日志可见性）
- `guard.error_log_hook` → `0`（关闭；`1` 启用 error_log() 的仅日志可见性）
- `guard.log_request_vars` → `0`（关闭；`1` 在 BLOCK 行上捕获 `$_GET`/`$_POST`/`$_COOKIE`）
- `guard.redact_putenv` → `1`（开启；`1` 在日志中以 ERE 形态替换变量名形似机密的 `putenv()` 参数的值，`0` 原样记录值 — 匹配始终看到原始参数）
- `guard.log_channel` → `file`（`file` / `syslog` / `both`）
- `guard.log_format` → `text`（历史上的管道/制表符格式；`json` 每行写入一个 JSON 对象 — 见日志格式）
- `guard.include_filter` → 空（关闭；以逗号分隔的路径前缀列表 — 加上表示"任意流包装器"的特殊 `://` 条目 — 将 `guard.include_hook` 可见性钩子收窄到仅感兴趣的 include，例如 `/tmp/,/dev/shm,php://,://`）
- `guard.test_rule` → 空（关闭；仅限 CLI/phpdbg — 离线规则测试器，见下文）
- `guard.incoming_request_id_header` → 空（关闭；设置为 HTTP 头名称（如 `X-Request-ID`）时，该头的值成为本请求每条 guard 日志行的 `request_id` — 与代理/APM 关联；头缺失或不安全时回退到内部生成的 id）
- `guard.log_buffer` → `0`（关闭；每行同步写入；`1` 开启后 LOG 行按请求缓冲并一次性批量写入 — 见日志格式）
- `guard.log_buffer_size` → `65536`（64 KiB；LOG 缓冲超过该字节数时立即写出，`0` 禁用上限）
- `guard.reload_interval` → `0`（每次请求都执行规则/白名单文件的 `mtime` 检查以及目录策略的脚本路径解析 — 历史行为；设为 `N` 秒后，每个 worker 对这两项最多每 N 秒执行一次，因此未触发任何被钩住函数的请求在 `RINIT` 中不会产生任何 guard 系统调用 — 见性能）

`guard.empty_rules_action` 控制 `block_pattern` 模式下无可用规则时的行为（**默认 `block`** — fail-closed）：

| 值      | 行为                                          | 推荐用于                                             |
|---------|-----------------------------------------------|------------------------------------------------------|
| `allow` | 允许调用（遗留行为，不再是默认）              | 仅用于保持原有兼容性                                 |
| `block` | 以 `(no_rules)` 规则阻止调用                  | **默认；生产** 环境的 `block_pattern` 部署           |
| `log`   | 以 `(no_rules)` 记录并允许                    | 分阶段部署 — 观察空规则集的频率                      |

`guard.allow_runtime_reload` — 若为 `1`，`guard_reload()` 按需重新加载规则。默认 `0`（警告并返回 `false`）。保持禁用 — 规则文件位于可信计算基路径。

`guard.max_log_lines_per_request` — 限制每个请求的日志行数。达到上限后发出一个 `TRUNCATED` 行，后续调用不被记录。`0` 禁用上限。

`guard.max_log_size` — 文件超过大小时跳过写入（一次警告）。扩展不轮转日志。

`guard.max_arg_length` — 对每次 hook 调用中用于正则匹配和记录的字符串化参数设置的硬上限（默认 65536 = 64 KiB，`0` 禁用）。若没有此上限，一次携带数 MB 参数的 `exec()`/`eval()` 调用（仅受 `post_max_size` / `memory_limit` 约束）会被完整捕获、转义、正则扫描，并作为一条巨大的日志行写入：内存/CPU 放大与单请求磁盘填充向量。超限时的行为：

- 日志中的捕获被截断到上限长度，并以显式标记 ` ...[guard:TRUNCATED]` 结尾，便于区分截断捕获与完整捕获；
- 在阻断模式下，调用以合成规则 `(oversize_args)` 被阻断 — 超过上限的捕获无法可靠求值，因此调用 fail-closed；
- 在 `log` 模式下不阻断任何调用，仅记录截断后的捕获。

`guard.log_request_vars` / `guard.redact_putenv` — 机密脱敏。这两个设置都不影响**匹配**：规则和白名单始终对原始参数求值。脱敏仅作用于写入日志的副本，它把机密值替换为描述该值形态的 POSIX ERE 片段，因此可以直接从 BLOCK 行写出白名单规则，而无需猜测值：

| 观察到的值 | 记录为 |
|------------|--------|
| `hunter2`（小写字母数字） | `[a-z0-9]{7}` |
| `d41d8cd98f00b204e9800998ecf8427e`（小写十六进制 — 属字母数字，因此使用通用字符类） | `[a-z0-9]{32}` |
| `3F2A9c7d41b8e6052d7a9ccb1f3e8a04`（大小写混合十六进制） | `[A-Za-z0-9]{32}` |
| `aBc-123_xyz`（base64url 风格令牌） | `[A-Za-z0-9_-]{11}` |
| JWT（三个以点分隔的段） | `[A-Za-z0-9_-]+.[A-Za-z0-9_-]+.[A-Za-z0-9_-]+` |
| `P@ssw0rd!`（可打印特殊字符，最多 8 个不同字符） | `[A-Za-z0-9@!]{8}` |
| 空值 | `(redacted:empty)` |

超过 4096 字节的捕获使用开区间（`{4096,}`），因为该值可能已被 `guard.max_arg_length` 截断。含空白或不可打印字节的值回退为 `[^[:space:]]{N}` / `.{N}`。当键名转为小写后包含 `password`、`passwd`、`pwd`、`pass`、`secret`、`token`、`apikey`、`api_key`、`auth`、`authorization`、`credential`、`private`、`session`、`sessid`、`csrf`、`key`、`jwt`、`preload` 之一（有意采用子串匹配 — `monkey` 也会被脱敏），或长度达到 256 个字符及以上时，该键被视为机密。启用 `guard.redact_putenv=1` 后，同一测试也应用于 `putenv("NAME=VALUE")` 参数的变量**名**：`putenv("SECRET=abc123")` 记录为 `SECRET=[A-Za-z0-9]{6}`，而规则仍看到 `SECRET=abc123`。设置 `guard.redact_putenv=0` 可原样记录 `putenv()` 的值。

`guard.log_format` — 文件通道的行格式。`text`（默认）逐字节保留历史上的管道/制表符布局。`json` 每行写入一个 JSON 对象，字段相同且带类型（`pid` 和 `line` 是数字；缺失的请求字段为 `null`）— 面向偏好结构化记录而非按 `" | "` 切分的日志采集器（Filebeat/Vector/fluent-bit）和 SIEM 管道。syslog 通道不受影响。软件包附带的通知器守护进程可解析两种格式。

`guard.include_filter` — `guard.include_hook` 可见性钩子的可选快速预过滤器。框架应用每个请求会包含数百个文件；设置该过滤器后，凡不以任一配置前缀开头 — 或对于特殊 `://` 条目，不含流包装器标记 — 的路径都会完全跳过指示符扫描、include 规则求值和日志写入。示例：

```ini
guard.include_hook=1
guard.include_filter=/tmp/,/dev/shm,/proc/,php://,data://,://
```

条目是路径/包装器前缀（`/tmp/` 匹配 `/tmp/staging/x.php`；`php://` 匹配 `php://input`）；条目 `://` 匹配路径中任意位置的任何流包装器。为空（默认）时保持原有行为：检查每个被包含的路径。该过滤器只收窄*被记录*的内容 — 它从不阻断，exec 系列钩子也不受影响。

`guard.test_rule` — 离线规则测试器，仅限 CLI/phpdbg。设置为 `<函数> <参数>` 时，guard 在请求启动时打印哪些已加载规则和白名单条目匹配该示例调用（原始与 shell 归一化后）以及每种运行模式会做什么，然后在该请求的剩余部分强制 `guard.mode=none`：

```bash
php -d extension=guard.so \
     -d guard.rules_file=/etc/php-guard/8.6/rules.conf \
     -d 'guard.test_rule=exec rm -rf ${IFS}/tmp' -r '1;'
```

`-r` 的载荷必须非空（`1;` 是空操作语句）：当 `-r` 代码编译为 NULL op-array 时，PHP 7.0–7.4 会以状态 254 退出，而空字符串在这些版本上总是产生这种情况。`guard.test_rule_file` 可选地提供文件上下文，供带 `file=` 条件的规则匹配（即调用本应发生所在的文件）。更友好的前端是 `tools/test-rule.php`（参见 README 中的 [Repository Contents](../README.md#repository-contents)）：

```bash
php tools/test-rule.php --func=exec --args="c'u'rl http://10.0.0.1/x" \
    --rules=examples/paranoid-read-only.rules.conf \
    --file=/var/www/html/index.php
```

值包含 `|` 或 `&` 时请加引号（`-d 'guard.test_rule="…"'`）— PHP 将未加引号的 `-d` 值解析为 INI 表达式。在 web SAPI 上该设置会被拒绝并发出启动警告、完全被忽略，因此 `php.ini` 中的杂散条目永远不会在生产池上禁用 guard。

`guard.incoming_request_id_header` — 可选的代理/APM 关联。设置为 HTTP 头名称（如 `X-Request-ID`）后，guard 在构建本请求第一条日志行时在 `$_SERVER`（`HTTP_X_REQUEST_ID`）中查找该头，并将其值用作本请求每条日志行的 `request_id` — 因此 BLOCK 事件携带反向代理、CDN 或 APM 已经记录的精确关联键，guard 行无需对照表即可加入分布式追踪。该值仅在为可打印 ASCII、不含空白或日志行分隔符（`|`、制表符、引号、反斜杠）且不超过 128 字节时原样使用；其他情况（头缺失、为空、二进制、过长）回退到内部生成的 id。`PHP_INI_SYSTEM`，默认为空。

`guard.log_buffer` — 按请求缓冲 LOG 行（可选，默认关闭；设为 `1` 开启）。LOG 行被追加到每请求缓冲区，而不是逐行写入；缓冲区在 (a) 请求关闭时、(b) 每条同步行 — `BLOCK`/`ALLOW`/`TRUNCATED` — 之前，以及 (c) 超过 `guard.log_buffer_size` 时写出，因此文件保持时间顺序。只产生 LOG 的请求在运行期间付出零写系统调用，长请求的 LOG 行成批落盘。BLOCK 证据从不缓冲 — 崩溃或 `kill` 不会丢失它。默认关闭，因为默认模式是 `log`：审计行必须在事件发生的那一刻落盘（对 `tail -f` 可见），并在请求被直接杀死而未执行关闭阶段时仍然保留（PHP-FPM 的 `request_terminate_timeout` 发送 SIGTERM），因此 `guard.log_buffer=0` 保持历史的逐行写入行为。syslog 通道（仅 BLOCK 事件）不受影响。

`guard.log_buffer_size` — LOG 缓冲的写出上限（字节，默认 65536 = 64 KiB）：缓冲字节超过该大小时立即写出。它在 `guard.max_log_lines_per_request` 之外限制了单个请求在 LOG 洪水中可占用的内存。`0` 禁用上限（仅在请求结束/同步行之前写出）。

## 目录策略

位于 `guard.policy_dir`（默认 `/etc/php-guard/<版本>/policy.d`）。INI 格式：

```ini
path=/var/www/uploads
guard.mode=block_all
guard.allow_log_file=/var/log/php-guard-uploads.log
```

- 最长匹配路径前缀优先。
- 仅在 MINIT 加载（更改需要重新加载 FPM）。
- 策略文件以 `O_CLOEXEC` 和 `O_NOFOLLOW` 打开（平台不支持 `O_NOFOLLOW` 时拒绝加载）。
- 按 `guard.policy_owner` / `guard.policy_group`（默认 `root:root`）检查属主/属组 — 既针对策略文件，也针对 **`guard.policy_dir` 目录本身**；该目录为全局可写时同样被拒绝（否则在共享主机上，文件可能在列出目录与打开之间被替换）。无法解析属主/属组，或策略目录位于 `DOCUMENT_ROOT` 内，会中止策略加载；目录缺失时静默跳过（不加载任何策略）。
- `guard.mode` 接受与 INI 设置相同的词汇：`log`、`block_all`、`block_pattern` 以及 `none` / `disabled`，因此策略可以为某一路径关闭 guard — 请将 `policy.d` 视为可信计算基的一部分。策略文件中无效的 `guard.mode` 会发出警告并导致整个文件被忽略（该路径保持基础模式）；`php.ini` 中无效的 `guard.mode` 则 fail-closed 为 `block_all`。
- `path` 必须是绝对前缀（规范化后不带末尾斜杠）。

推荐用于对不受信任目录应用 `block_all`。

## 规则与白名单格式

规则文件和白名单文件使用相同格式。经典的两字段规则完全向后兼容。

### 经典格式（仍受支持）

```
函数名    参数模式
```

- 空行和 `#` 开头行被忽略。
- 参数模式为 POSIX 扩展正则表达式（`REG_EXTENDED | REG_NOSUB`）。
- 模式 `*`（或空模式）匹配所有参数。
- `regcomp` 失败 → 警告，规则忽略。

示例：

```
exec        (.*)(;|\||&&|\$\(|`)(.*)
system      (.*)(;|\||&&|\$\(|`)(.*)
eval        (base64_decode|eval|system|exec|passthru)
shell_exec  .*
```

### 扩展格式（字段条件）

可在前两个 token 后添加可选的 `field=pattern` 条件。同一行上的所有条件为 **AND** 关系。

语法：

```
函数名  参数模式  [field=pattern ...] [action=log|block]
```

- 第一个 token：函数名或 `*`（任意被钩住的函数）。通配规则保存在一个小型的旁路列表中，在按函数的哈希查找之后遍历，因此单条 `*` 规则不再使整个规则集退回线性扫描；fail-safe 顺序得以保留（阻断规则仍然优先于匹配的 `action=log` 规则）。
- 第二个 token：参数模式（POSIX ERE），或 `*` 跳过参数检查。
- 后续 token：可选条件，外加至多一个 `action=` token。
- `action=log` 将规则标记为仅日志：命中时把规则文本记入 guard 日志并**允许**调用 — 这是从 `log` 到 `block_pattern` 分阶段推进的路径（一次提升一条规则）。`action=block` 是默认。命中的 `action=log` 规则永远不会遮蔽阻断规则：只要任何阻断规则命中同一调用，无论规则在文件中的顺序如何，调用都会被阻断（fail-safe）。畸形的 `action` 值会拒绝整行。
- 值恰好为 `*` 时为 no-op（忽略该条件）。
- 未写出的字段不检查。
- 值中的 `*` 为 glob 通配符（匹配任意序列，包括 `/`）。
- 值可用双引号或单引号包裹以保留空格和特殊字符。

支持的字段：

| 字段               | 含义                                       |
|--------------------|--------------------------------------------|
| `file`             | 调用所在文件（最近的用户帧）               |
| `backtrace_file`   | 最近回溯帧的文件                           |
| `header`           | 完整序列化的 HTTP 头 blob                  |
| `header.<Name>`    | 特定头（名称大小写不敏感）                 |
| `user_agent`       | User-Agent 便捷字段                        |

示例：

```
exec  (.*)  file=/var/www/upload/*
system *    backtrace_file=*/eval/*.php
exec  (.*)  header.User-Agent=*curl*  header.X-Requested-With=XMLHttpRequest
exec  *     header=*internal-proxy*
exec  "(.*)(&& |\|\| |;)(.*)"  header.User-Agent="*Mozilla*Windows*"
imap_open  \{.*rsh=
imap_open  \{
```

最后两行用于覆盖 `imap_open()`（仅在加载了 `imap` 扩展时有效）：mailbox 参数最先被字符串化，因此 `imap_open  \{.*rsh=` 阻断会使 c-client 启动 `rsh`/`ssh` 的 mailbox（CVE-2018-19518 向量），`imap_open  \{` 阻断所有 mailbox。同样的行写入 `whitelist.conf` 即可在 `block_all` 目录中放行匹配的 mailbox。

匹配语义（规则和白名单均适用）：

1. 匹配函数名（除非为 `*`）。
2. 匹配参数正则（除非为 `*`）。
3. 对每个写出的条件：模式恰好为 `*` 则忽略；所需字段缺失则不匹配；否则进行 glob 匹配（`fnmatch`，不带 `FNM_PATHNAME`）。
4. 白名单仍优先于阻断规则。

未知字段名为加载时解析错误（避免拼写错误静默失效约束）。现有两字段规则无需修改即可加载。

其他加载时校验与警告：

- 超过 32 个 token 的行在加载时会被拒绝并发出警告。
- 引号未闭合或 token 过长时，整行带警告被忽略。
- 条件后出现多余 token（如含空格且未加引号的模式）时整行被拒绝 — 请给模式加引号。
- 已知字段名写在参数模式的位置（如 `exec user_agent=*`）会被拒绝并给出提示（是否想写 `exec * user_agent=*`？）。
- **基于客户端可控的 `header.*` / `user_agent` 条件的白名单条目会在加载时发出警告**：任何请求都可以伪造这些头，因此这样的白名单本质上就是完全绕过。

`header.<Name>` 条件名大小写不敏感；名称被归一化为小写且 `_` 转换为 `-`（因此 `header.X-Requested-With` 匹配服务器变量 `HTTP_X_REQUESTED_WITH`）。头名称中的 glob 元字符会被拒绝（不可能匹配）。

白名单条目优先于同函数的黑名单匹配（当存在文件/头条件时同样适用）。

### 参数如何被字符串化并匹配

规则匹配 hook 调用的**字符串化**参数：

| 参数类型 | 表示                          |
|----------|-------------------------------|
| string   | 其字节                        |
| int      | 十进制数字                    |
| float    | 十进制（通过 `serialize_precision`） |
| bool     | `true` / `false`              |
| null     | `null`                        |
| array    | 有界摘要：`[elem1 elem2 …]` — 内联字符串/整数，最多 8 个元素，嵌套深度 1；字符串键渲染为 `key=value`（`proc_open`/`pcntl_exec` 的环境变量映射）；更深或空数组渲染为 `<array>` |
| object   | `<object>`                    |
| reference| `<reference>`                 |

有界渲染使 `proc_open(['/bin/sh','-c',$cmd])` 和 `pcntl_exec($path, $argv)` 对规则可见 — 数组元素是匹配字符串的一部分。

**Shell 归一化通道。** 对进程执行类函数（`exec`、`system`、`shell_exec`、`passthru`、`proc_open`、`popen`、`pcntl_exec`），规则被求值两次：一次针对原始字符串化参数，一次针对其 *shell 归一化* 副本：

- 剥离单引号和双引号（`c'a't /etc/passwd` → `cat /etc/passwd`）；
- 解码 `\x` 十六进制、八进制和 `$'…'` ANSI-C 转义序列（`$'ca\x74'` → `cat`）；
- 将 `${IFS}` 和裸 `$IFS` 展开为空格（`cat${IFS}/etc/passwd` → `cat /etc/passwd`）；
- 折叠未引用的换行、回车和制表符为空格；
- **对绝对路径词中的通配符 glob 按文件系统展开**，与执行 shell 的行为一致（`/b?n/c?t` → `/bin/cat`），因此针对真实二进制的规则能捕获混淆后的调用；多个匹配结果按词法顺序展开为以空格连接的列表（shell 会排序路径名展开；这里使用字节序，因此结果在不同文件系统和区域设置下是确定性的），glob 无匹配（或超出有界扫描）的词保持其字面形式；
- **当命令链中包含解码器时解码编码的载荷**，并将解码后的可打印文本追加到归一化副本，因此规则匹配的是 shell 实际将执行的内容而非密文。解码过程识别常见的加载器形态，并持续展开嵌套层（最多三层）：
  - 管道解码器 — `base64 -d`（也包括 `openssl enc -d -base64` / `openssl base64 -d`）、`base32 -d`、`xxd -r -p`（十六进制）：命令中每个 token 形态的词都会被解码（`echo <b64>|base64 -d|sh`、`echo <hex>|xxd -r -p|sh`）；解码结果本身仍是 token 的 token 会再次解码，因此 `echo <b64 of b64>|base64 -d|base64 -d|sh` 会得到最内层的载荷；
  - 压缩 — 解码后的数据块若不是可打印文本而是 gzip/zlib 流（`base64 -d | gunzip` / `zcat` 加载器形态），则在构建检测到 zlib 时被解压（每个数据块最多 8 KiB；`--enable-guard-zlib`，自动检测；`php -i` 显示 `Payload inflate => zlib …`）。没有 zlib 时压缩数据块保持编码状态；bzip2/xz/zstd/lz4 流在任何构建上都无法继续展开；
  - `rev` — 反转后的归一化命令会作为额外的匹配候选提供，因为那正是下一个管道阶段收到的文本（`echo '<reversed>'|rev|sh`）；
  - 接收内联代码的解释器 — `python -c`、`perl -e`/`-E`、`php -r`/`-R`、`ruby -e`、`node -e`：载荷是代码*内部*的字符串字面量（`php -r 'eval(base64_decode("…"));'`、`python3 -c "import base64;exec(base64.b64decode('…'))"`），因此会扫描原始参数中嵌入的 base64/base64url（16 个以上字符）和十六进制串，并逐个解码。

  该过程从不执行任何内容，并在每个维度上都有界（每段文本最多 4 个 token 和 8 个嵌入串，嵌套深度 3，每个数据块最多 8 KiB 解压输出，每次调用最多追加 32 KiB 载荷）。它只会*增加*匹配候选 — 原始参数的匹配仍先行执行 — 不包含上述解码器的命令其归一化结果与之前完全相同（没有 `base64 -d` 时 base64 形态的词保持原样）。

这两项新增只会为规则引擎*增加*匹配候选（fail-safe：只多阻断，从不少阻断），并且在现有的单次归一化通道内运行 — 对于本就付出 `fork`/`execve` 代价的进程执行调用的冷路径而言只有几微秒。

原始或归一化形式任一命中规则即阻断。这关闭了这些函数经典的引号和 `${IFS}` 绕过 — 但仍是最佳努力启发式，非保证（见安全注意事项）。

整个字符串化参数串（原始与归一化）均受 `guard.max_arg_length` 约束。

**规则匹配引擎。** 当构建主机具有 libpcre2-8 时，规则以 PCRE2 (JIT) 编译 — 这与 PHP 7.3+ 在发行版构建中已经加载的库相同，因此 JIT 匹配器通常胜过 glibc 的 `regexec()`，且不需要额外的库页面。`--disable-guard-pcre2`（或构建主机没有头文件/库）则编译未改动的 POSIX ERE 路径；两种情况下规则语法与语义完全相同，`php -i` 显示当前启用的引擎。

## 日志格式

```
[2026-12-24T15:00:00.123Z] | 12345 | 12345-1703250000123456 | 192.168.1.100 | example.com | /index.php | GET | Mozilla/5.0 | exec | ls \| grep foo | /var/www/app.php:42 | BLOCK\t(.*) (;|\||&&|\$\(|`)(.*)\t@index.php:12 >> handle@/var/www/app.php:38 >> exec@/var/www/app.php:42\tGET[cmd=shell_exec] POST[password=[a-z0-9]{7}]
```

12 个 `|` 分隔字段；最后字段包含制表符分隔的值：`action`、`rule`、`backtrace`，随后（仅在启用 `guard.log_request_vars=1` 的 BLOCK 行上）是请求变量捕获，最后是 referer（`HTTP_REFERER`，无则为 `-`/空）。末尾的制表符字段只会追加、从不插入，因此 `|` 字段数 — 以及针对它编写的每个解析器 — 保持不变；旧日志行只是尾部字段更少。

在 `mode=log` 模式下 `rule` 字段同样会被分类：白名单和规则会对每条被记录的调用进行评估（从不阻断），因此 `rule` 记录了调用为何通过 — `(whitelist)`、匹配到的规则模式（包括在 `block_pattern` 模式下会阻断的规则），或两者均未命中时保持为空。通知器的 `LOG_HIT_FILTER` 依赖该信息。

时间戳为 ISO-8601 UTC、毫秒精度（`2026-12-24T15:00:00.123Z`），因此 guard 行可与访问日志、journald 和通知器明确关联，同一秒内的突发仍可排序。

### 缓冲的 LOG 写入（guard.log_buffer）

启用 `guard.log_buffer=1`（可选 — 默认为 `0`，每行在发生时即写入）时，LOG 行**按请求缓冲**，成批到达文件 — 在请求结束时、缓冲超过 `guard.log_buffer_size` 时，或恰在下一条同步行之前。`BLOCK`、`ALLOW` 和 `TRUNCATED` 行总是在产生的那一刻同步写入，且写它们之前会先写出缓冲，文件保持时间顺序。通过 `tail -f` 观察日志的运维应预期长请求的 LOG 行在请求结束后出现；fail2ban 不受影响（它只匹配 `| BLOCK |` 行，这些行是同步的），通知器本就异步 tail。每行内的 request_id、IP/host/URI 上下文与时间戳不变 — 改变的只是 `write` 的时刻。C 侧的流重新验证（dev/inode 检查至多每秒一次）发生在缓冲写出时，因此长请求期间的轮转同样被接手。

**`pcntl_fork()` 与缓冲区。** 请求进行中由 `pcntl_fork()` 创建的子进程会继承父进程内存的副本 — 其中包括已缓冲的 LOG 行。扩展挂钩 `pcntl_fork()` 仅为一个目的：在子进程中（调用返回 `0`）立即丢弃继承的缓冲区，因此 fork 之前记录的行只会由父进程在其关闭时写入一次。随后两个进程各自正常缓冲并刷写自己 fork 之后的行（各自带有自己的 `pid`）。该挂钩对策略是透明的 — 不做规则求值、不产生日志行，`pcntl_fork()` 不是可阻断的 sink — 子进程沿用父进程的 `request_id`，因为它继续的是同一个请求。未启用 `guard.log_buffer=1` 时无需重置任何内容，该挂钩只是直接透传。

默认关闭的原因：默认模式是 `log`，而审计行在产生的那一刻价值最高 — 对正在查看日志的运维可见，并且在请求未执行关闭阶段就终止（崩溃、`kill -9`，或 PHP-FPM 在 `request_terminate_timeout` 时发送的 SIGTERM）时仍然留在磁盘上。这类请求被缓冲的 LOG 行会丢失。在 LOG 洪水场景下开启该选项是合理的取舍；BLOCK 证据从不依赖它。

### 请求变量捕获（BLOCK 行）

启用 `guard.log_request_vars=1` 后，BLOCK 行携带一个末尾字段，包含请求超全局变量的有界渲染 — 利用载荷通常所在之处（`?cmd=`、webshell 请求的 POST body）：

- 格式：`GET[k=v, ...] POST[...] COOKIE[...]`；每组最多 16 对。
- 整个字段受 `guard.max_arg_length` 约束，被截断时带有 ` ...[guard:TRUNCATED]` 标记。
- 形似机密的键（`password`、`passwd`、`pwd`、`pass`、`secret`、`token`、`apikey`/`api_key`、`auth`、`authorization`、`credential`、`private`、`session`、`sessid`、`csrf`、`key`、`jwt`、`preload`，以及过长无法检查的键）绝不会以明文进入日志：其值被替换为该值的 **POSIX ERE 形态**（`POST[password=[a-z0-9]{7}]`、`token=[A-Za-z0-9]{32}`、JWT 为三段形态 — 见[配置](#配置)中的表格），因此白名单规则可以直接从 BLOCK 行粘贴而来。该形态绝不包含反斜杠、空格或逗号，因此不会破坏以 `, ` 分隔的字段格式。
- 值与其他字段一样被转义；非标量值渲染为 `<value>`。含有嵌入 NUL 字节的值会完整记录到上限为止（转义器收到精确长度，因此 NUL 之后的内容不会丢失）。
- `putenv()` 调用以同样方式脱敏：当变量名形似机密时，记录的参数为 `NAME=<ERE 形态>`（`SECRET=[A-Za-z0-9]{6}`），而规则匹配仍看到原始值。由 `guard.redact_putenv` 控制（默认 `1`）。

写入日志前转义：`\n`、`\r`、`\t`、`\\`、`|`、`\0`、`<`、`>`、`?`；其他所有 C0 控制字符及 DEL 写作 `\xNN`（ESC 变为 `\x1b`）。

最后字段中的特殊值：

- `action` 为 `BLOCK`、`LOG`、`ALLOW`、`NONE` 或合成的 `TRUNCATED`（达到每请求日志行数上限）之一。
- `rule` 可为合成值：`(no_rules)`（`block_pattern` 模式下空规则集）或 `(oversize_args)`（参数捕获超过 `guard.max_arg_length` 且调用 fail-closed）。
- 被 `guard.max_arg_length` 截断的参数捕获以字面标记 ` ...[guard:TRUNCATED]` 结尾。

### JSON 日志行（guard.log_format=json）

`guard.log_format=json` 将同样的信息以每行一个 JSON 对象写入，供偏好结构化记录的日志采集器和 SIEM 管道使用：

```json
{"ts":"2026-12-24T15:00:00.123Z","pid":12345,"request_id":"…","ip":"192.168.1.100","host":"example.com","uri":"/index.php","method":"GET","user_agent":"Mozilla/5.0","func":"exec","args":"ls | grep foo","file":"/var/www/app.php","line":42,"action":"BLOCK","rule":"\\b(rm|curl)\\b","backtrace":"…","request_vars":null,"referer":null}
```

- 每行携带**相同的键集**：`ts`、`pid`、`request_id`、`ip`、`host`、`uri`、`method`、`user_agent`、`func`、`args`、`file`、`line`、`action`、`rule`、`backtrace`、`request_vars`、`referer`。
- `pid` 和 `line` 是 JSON 数字；SAPI 缺失的请求字段（CLI 运行、缺失头部）为 `null` 而非 `-`；未捕获任何内容时 `backtrace`/`request_vars` 为 `null`，`""` 对应文本格式的空 rule 字段。
- 字段值是**原始**值并带 JSON 字符串转义（`"`、`\`、控制字符写作 `\n`/`\u00XX`）；≥ 0x80 的字节原样通过。
- 该行在与文本格式相同的单个缓冲区中构建，因此每事件开销相同；syslog 通道不受影响；软件包附带的通知器守护进程可解析两种格式。

### CLI 上下文

当 `guard.backtrace=1` 或 `guard.backtrace_log=1` 且 SAPI 为 `cli` 或 `phpdbg` 时，**每一**条目（包括通常无帧列表的 LOG/ALLOW）的回溯字段都会附带：

```
[cli:user=root(sudo:alice),script=/var/www/cron/job.php,parent=cron]
```

- `user` — PHP 进程的有效 Unix 用户；经 `sudo` 启动时标注实际调用者 `root(sudo:alice)`；无法解析时回退为 `uid:<数字>`。
- `script` — 入口脚本（CLI SAPI 正在执行的内容；回退到 `$_SERVER['SCRIPT_FILENAME']`，再到 `argv[0]`）。
- `parent` — 来自 `/proc/<ppid>/comm` 的父进程名（仅 Linux；用于区分 `cron`、`bash`、`sudo`、`supervisord` 等）。

这使得控制台/cron 来源的事件可归因，即使 CLI 运行的 `REMOTE_ADDR` / `HTTP_HOST` 为 `-`。

### syslog 通道与 fail2ban

`guard.log_channel=syslog|both` 会额外（或独占地）通过 `openlog("php-guard", LOG_PID, LOG_AUTH)` 将 **BLOCK 事件**写入 syslog — 每个事件一条有界行（`func`、`rule`、`ip`、`uri`、`request_id`、截断的 `args` 摘录）。它们进入 journald / `auth.log`，`journalctl` 和现有监控无需 tail guard 日志即可看到。`syslog` 模式下 `guard.log_file` 不受影响（完全不写文件）；`both` 保留文件。

软件包附带现成的 fail2ban 过滤器，像 logrotate 片段一样**每个 PHP 版本安装一份**（`packaging/fail2ban-filter.conf` → `/etc/fail2ban/filter.d/php<版本>-guard.conf`；共存的 `phpX.Y-guard` 包永不冲突，每个 jail tail 各自版本的日志）：

```ini
# jail.local — PHP 8.4 示例
[php8.4-guard]
enabled  = true
filter   = php8.4-guard
logpath  = /var/log/php8.4-guard.log
maxretry = 2
findtime = 600
bantime  = 3600
```

fail2ban 本身不是软件包依赖：只有在你启用 jail 时过滤器才会生效。`tests/check-deb.sh` 会断言构建的 `.deb` 中存在按版本的过滤器文件且版本已替换。

过滤器匹配 `REMOTE_ADDR` 字段（`<HOST>`）中含客户端 IP 的 `| BLOCK |` 行。Guard 的字段转义（字段内的字面 `|` 变为 `\|`）保证了未转义的 ` | BLOCK\t` 分隔符只能来自日志写入者，伪造的参数无法伪造 BLOCK 行。CLI 运行在该字段记录 `-`，永不匹配。

**不会静默丢失。** `openlog()` 和 `syslog()` 从不报告失败，因此在 `syslog`/`both` 模式下，缺失的 syslog 守护进程会悄悄丢弃每一个 BLOCK 事件。因此首次向 syslog 写入时会探测一次 `/dev/log`，当没有进程监听时向 PHP 错误日志发出一次性 `E_WARNING`（"no syslog daemon is listening on /dev/log; syslog events will be dropped"）。该警告只发出一次：之后启动的守护进程仍会收到事件（glibc 会重试连接）。

## 企业微信通知器

参见 `guard-notifier.py` 和 `notifier.env.example`。通知器是独立进程，tail 守护日志并将事件转发到 webhook — 不要合并到 PHP 请求路径。

**提供商。** 内置四个 webhook 提供商，仅由你设置的变量决定：企业微信（WeChat Work）markdown webhook、Slack incoming webhook（`{"text": …}`）、Discord webhook（`{"content": …}`），以及接受 JSON 主体（Mattermost、Rocket.Chat、自建收集器）的通用 JSON webhook（`{"text": …}`）。一个事件会发往其通道的**每个**已配置目的地，并且需要任意提供商的一个 BLOCK URL。现有仅企业微信的配置保持不变。增加提供商不会给 PHP 请求带来任何开销 — 通知器异步 tail 日志。

两种 guard 日志格式均可识别：经典文本格式和 `guard.log_format=json` 行。

配置（环境变量，见 `notifier.env.example`）：

| 变量 | 默认值 | 含义 |
|------|--------|------|
| `WECOM_URL_BLOCK` | —（见注） | BLOCK 事件的企业微信 webhook；需要任意提供商的至少一个 `*_URL_BLOCK` |
| `WECOM_URL_ALLOW` | 空 | ALLOW 事件的企业微信 webhook |
| `WECOM_URL_LOG` | 空 | LOG 事件的企业微信 webhook |
| `SLACK_URL_BLOCK/ALLOW/LOG` | 空 | 三个通道的 Slack 目的地 |
| `DISCORD_URL_BLOCK/ALLOW/LOG` | 空 | 三个通道的 Discord 目的地 |
| `WEBHOOK_URL_BLOCK/ALLOW/LOG` | 空 | 三个通道的通用 JSON webhook 目的地 |
| `PHPGUARD_LOG` | `/var/log/php<版本>-guard.log` | 要 tail 的 guard 日志：可以是单个路径、逗号分隔的路径列表和/或 shell 通配符 — 例如 `/var/log/php8.6-guard.log,/home/*/guard-cli.log`。覆盖普通用户运行 PHP CLI 的情况 — 其 guard 日志不是 FPM 池写入的全局文件。字面路径即使文件尚不存在也会被跟随（`tail -F` 等待）；通配符条目每 30 秒重新扫描，启动后创建的日志文件会被自动接手。软件包附带的示例配置在构建时按包的 PHP 版本模板化 |
| `MIN_ACTION` | `BLOCK` | 转发的最低动作级别（`LOG` < `ALLOW` < `BLOCK`） |
| `ALLOW_FUNC_FILTER` | 空 | 逗号列表：仅这些函数产生 ALLOW 通知 |
| `LOG_FUNC_FILTER` | 空 | 逗号列表：仅这些函数产生 LOG 通知（`ALLOW_FUNC_FILTER` 的对应版本）。扩展未挂钩的条目会被忽略，且没有任何有效条目时视为“所有函数” — 过滤器只能收窄通道，永远无法将其静音。已挂钩的名称：`exec`、`system`、`shell_exec`、`passthru`、`proc_open`、`popen`、`pcntl_exec`、`putenv`、`dl`、`assert`、`mail`、`mb_send_mail`、`error_log`、`eval`、`include` |
| `BLOCK_FUNC_FILTER` | 空 | 与 `LOG_FUNC_FILTER` 相同的规则，作用于 BLOCK 通知 |
| `LOG_HIT_FILTER` | 空 | LOG 通知的命中类型过滤（逗号列表）：`whitelist`（命中 whitelist.conf）、`blacklist`（命中 rules.conf 规则或阻断策略，如 `(block_all)`/`(no_rules)`）、`none`（无规则命中）。无效条目会被忽略；为空或全部无效 = 所有命中 |
| `DEDUP_WINDOW` / `BATCH_WINDOW` / `BATCH_MAX` | `300` / `15` / `30` | 去重窗口（秒）、批量窗口（秒）、每批最大事件数 |
| `RATE_LIMIT_PER_MIN` | `18` | 每分钟最大消息数；WeCom errcode `45009` 和 Slack/Discord HTTP `429` 额外休眠（上限 60 秒） |
| `MAX_CONTENT` | `3800` | 消息最大大小（字节）；Slack/Discord 消息还受其 API 进一步限制（3000 / 2000 字节） |
| `NOTIFIER_SOURCE_LABEL` | 空 | 硬编码的 `src: …` 来源标签；为空时自动解析（主机名 → FQDN → `HTTP_HOST` → `REMOTE_ADDR`） |
| `NOTIFIER_LANG` | `en` | 通知器自身输出（`--check`/`--test`、错误消息）及 WeCom 通知内静态标签的消息语言：`en`（默认）、`zh`（中文）、`pl`（波兰语）。可被 `--lang` 命令行参数覆盖。事件数据（函数名、URL、规则、动作）永不翻译 |
| `NOTIFIER_EXFIL_GUARD` | `1` | 开启 exfil guard：脱敏形似机密的值（`password=`、`token=`、`api_key=` 等 → `***`）并剥离 URI 查询串。扩展已脱敏为 ERE 形态的值（`password=[a-z0-9]{7}`）按原样转发 — 再次遮盖会破坏编写规则的提示 |
| `NOTIFIER_INCLUDE_ARGS` | `0` | 通知中包含 `args:`（exfil guard 开启时默认省略） |
| `NOTIFIER_INCLUDE_BACKTRACE` | `0` | 通知中包含 `bt:` |
| `NOTIFIER_INCLUDE_URI_QUERY` | `0` | 包含（已脱敏的）URI 查询串 |
| `NOTIFIER_ARG_MAX` / `NOTIFIER_BT_MAX` | `80` / `160` | 通知中 args/backtrace 字段的最大长度 |
| `NOTIFIER_ALLOWED_WEBHOOK_HOSTS` | `qyapi.weixin.qq.com,hooks.slack.com,discord.com,discordapp.com` | webhook 主机白名单（设置时为穷举；通用 JSON webhook 请添加你自己的主机） |

通知器内置的加固：

- **启动时 webhook URL 校验** — 每个已配置的 webhook 必须为 `https://`、不携带凭据，且主机在 `NOTIFIER_ALLOWED_WEBHOOK_HOSTS` 白名单内。
- **来源标注** — 每条通知带 `src: <标签>` 前缀，便于区分多服务器聚合。
- **带版本的通知** — 每条通知的头部、`--check`、`--test` 以及守护进程的启动行都会报告通知器所附带的 php-guard 版本。版本在软件包构建时从 `guard.c` 的 `GUARD_VERSION` 模板化生成，因此通知器与扩展始终携带相同的版本串（从代码检出目录运行的副本报告 `(dev)`）。
- **Exfil guard** — 默认最小化发往外部 webhook 的内容：省略 args 和回溯、剥离 URI 查询串、脱敏形似机密的值。
- **Markdown 转义** — 插入 WeCom markdown 消息的每个字段都被转义，伪造的 `User-Agent`/`REMOTE_ADDR` 无法向管理员的 WeCom 客户端注入 markdown。
- **背压** — 内部队列满时丢弃事件并发出限速警告，而不是阻塞或无限增长。

### 以 systemd 服务安装（Ubuntu 软件包）

通知器**默认不属于 deb 软件包**。普通的 `apt install php8.6-guard` 不会在 `/etc` 中放置任何与通知器相关的内容，也不启用或启动任何服务。软件包将原始材料放在 `/usr/share/php-guard/<版本>/` 下：

| 文件 | 用途 |
|------|---------|
| `guard-notifier.py` | 通知器脚本（opt-in 时安装到 `/etc/php-guard/<版本>/`） |
| `notifier.env.example` | 示例配置（opt-in 时安装为 `notifier.env`；`@PHP_VER@` 占位符在软件包构建时替换） |
| `php<版本>-guard-webhook-notifier.service` | systemd 单元，按此 PHP 版本渲染 |
| `install-notifier.sh` | 安装器/卸载器 |

在**软件包安装之后**安装通知器（以 PHP 8.6 为例）：

```bash
sudo /usr/share/php-guard/8.6/install-notifier.sh
```

成功时它会安装：

- `/etc/php-guard/8.6/guard-notifier.py` — 通知器脚本（模式 0755）；
- `/etc/php-guard/8.6/notifier.env` — 配置，仅在首次安装时从示例复制（模式 0600 — 存放你的 webhook 密钥；重新运行安装器永远不会覆盖它）；
- `/etc/systemd/system/php8.6-guard-webhook-notifier.service` — 单元（位于 `/etc/systemd/system`，因为它是本地管理的单元，不同于位于 `/usr/lib/systemd/system` 的 `php8.6-fpm.service`）— **安装为禁用状态**；不会自动启用或启动任何东西。

安装器随后打印信息和后续步骤的命令：编辑配置、发送测试消息，以及 `systemctl enable --now php8.6-guard-webhook-notifier`。

单元内容：

```ini
[Unit]
Description=php8.6-guard Webhook Notifier
Documentation=https://github.com/wieslawgolec/php-guard#readme
After=network.target

[Service]
Type=simple
EnvironmentFile=-/etc/php-guard/8.6/notifier.env
ExecStart=/usr/bin/python3 /etc/php-guard/8.6/guard-notifier.py
ExecReload=/bin/kill -USR1 $MAINPID
Restart=always
RestartSec=5
RestartPreventExitStatus=2
User=root
Group=root

[Install]
WantedBy=multi-user.target
```

#### 测试模式与配置检查

通知器脚本有两个面向操作员的模式（外加默认的守护进程模式）：

| 模式 | 作用 | 退出码 |
|------|--------------|------------|
| `guard-notifier.py`（无参数） | 运行守护进程（systemd 服务运行的内容） | 任何配置错误时为 `2` |
| `--test` | 向**每个已配置的 webhook URL**（`WECOM_URL_BLOCK`，以及设置时的 `WECOM_URL_ALLOW`/`WECOM_URL_LOG`）发送一条测试消息并按 URL 报告 `errcode` — 在启用服务之前验证已配置的 URL 可用 | 所有发送都返回 `errcode=0` 时为 `0`；配置无效（不发送任何东西）或任一发送失败时为 `1` |
| `--check` | 校验配置并打印报告 — 无网络、不发送任何东西 | 已配置时为 `0`；未配置/无效时为 `1` |
| `--env-file FILE` | 从 `FILE` 加载配置，而不是脚本旁边的 `notifier.env` | — |
| `--lang LANG` | 输出与通知标签的消息语言：`en` / `zh` / `pl`（覆盖 `NOTIFIER_LANG`） | — |

```bash
sudo python3 /etc/php-guard/8.6/guard-notifier.py --check   # 离线校验配置
sudo python3 /etc/php-guard/8.6/guard-notifier.py --test    # 每个已配置 webhook 一条测试消息
```

仍包含示例占位符（`…key=YOUR_…_KEY`）的 webhook URL 视为**未配置**。

#### 未配置的服务不会重启循环

服务在执行任何操作之前会检查配置：缺失、为空或仍是占位符的 `WECOM_URL_BLOCK`，或任何无效的 webhook URL（非 `https`、带凭据、主机不在 `NOTIFIER_ALLOWED_WEBHOOK_HOSTS` 内），会使通知器把问题打印到 stderr（→ journal）并以退出码 **2** 结束。单元设置 `RestartPreventExitStatus=2`，它针对该退出码停止 `Restart=always` — 因此在配置好之前启动服务只会报告一次问题并保持停止，而不是每 5 秒重启循环：

```bash
sudo systemctl start php8.6-guard-webhook-notifier
journalctl -u php8.6-guard-webhook-notifier     # 显示需要修复的确切内容
```

配置修复后（`--check` 通过、`--test` 成功），`systemctl start`（或 `enable --now`）正常运行守护进程。任何其他退出（崩溃、`SIGKILL` 等）仍会像以前一样在 `RestartSec=5` 后重启。

#### 服务管理

```bash
sudo systemctl start    php8.6-guard-webhook-notifier
sudo systemctl stop     php8.6-guard-webhook-notifier
sudo systemctl restart  php8.6-guard-webhook-notifier
sudo systemctl status   php8.6-guard-webhook-notifier
sudo systemctl enable   php8.6-guard-webhook-notifier    # 开机自启
sudo systemctl disable  php8.6-guard-webhook-notifier    # 不开机自启
```

#### 升级与移除

- **软件包升级** — `php<版本>-guard` 的 postinst 会刷新已安装的通知器：脚本和单元被更新到新的软件包版本，操作员的 `notifier.env` 永远不会被改动，运行中的服务会被重启一次（`try-restart`）以加载新脚本。没有先前安装的通知器的全新软件包安装只会打印指向 `install-notifier.sh` 的提示。
- **移除软件包** — `apt remove php8.6-guard` 不会移除已安装的通知器（脚本、配置和单元不是 dpkg 跟踪的文件）；服务会无害地继续运行（扩展移除后不再有新的 guard 行）。用以下命令清理：

  ```bash
  sudo /usr/share/php-guard/8.6/install-notifier.sh remove
  ```

  它会停止/禁用并删除单元和脚本，但**保留** `notifier.env`（你的 webhook 密钥） — 不再需要时手动删除该文件。

## 仅日志可见性钩子（include/require、error_log）

两个 opt-in 钩子将审计追踪扩展到其余 RCE 入口路径，而不做任何阻断决策：

- **`guard.include_hook=1`** — 钩住 `zend_compile_file`，即每个 `include`/`require` 的编译步骤。每个被包含的路径会对照 (a) 内置指示符集（`"://"` — 捕获 `php://input`、`php://filter`、`data://`、`phar://`、`zip://`、远程 URL — `/tmp/`、`/dev/shm`、`/proc/`）和 (b) 函数名为 `include` 的已加载规则进行检查。命中记录为一条 `LOG` 行，函数名为 `include`，参数为路径，并带有匹配的规则或 `(include_indicator:…)`。这显示了**哪个攻击者控制的文件被执行了** — webshell 的典型入口路径 — 补充了显示 shell 随后*做了什么*的 exec 系列钩子。
- **`guard.error_log_hook=1`** — 钩住 `error_log()`（仅日志；`error_log(..., 1, ...)` 是 `putenv()`/`LD_PRELOAD` 链剩余的接收者）。每次调用记录为一条 `LOG` 行。

两者默认关闭且从不阻断，与 `guard.mode` 无关（`none` 除外，它也禁用它们）。启用后的开销：每个 include 几次 `strstr` 调用外加一次规则求值（约 1–5 µs），每次记录的调用一次日志写入。禁用时唯一开销是一次布尔检查。

主脚本本身也经过同一个钩子：启用 `guard.include_hook=1` 后，每个请求会有一条命名入口脚本的 `include` 行。可通过无白名单的放行（它是仅日志）或不启用钩子来使其静默。

## 性能

| 操作                          | 大约开销          | 说明 |
|-------------------------------|-------------------|------|
| 无钩子调用的请求              | ~0                | 不进入钩子 |
| 允许的调用（仅日志）          | 10–20 µs          | 主日志写入 |
| 阻止的调用 + 回溯             | 30–60 µs          | 仅当 `backtrace=1` |
| 记录的调用 + 回溯（LOG 行）   | 30–60 µs          | 仅当 `backtrace_log=1` |
| 规则检查（< 200 条）          | 1–5 µs            | 线性扫描 |
| 规则检查（≥ 200 条）          | ~1 µs + k×regexec | 哈希查找 |

新上限增加整数比较和 `fstat()` — 本地文件系统可忽略。

日志流按路径缓存（打开一次，每行 `flock` + `fflush`）而不是每行 open/`fstat`/close：每次被记录的调用节省约 2–3 次系统调用，这在上限所防御的洪水场景中恰好重要。轮转在约 1 秒内自动被接手：`create` 风格（新 inode）重新打开流，`copytruncate` 通过每次写入的大小检查恢复。在 rename 与下一次重新验证之间写入的行落入已轮转的文件（数据保留在旧文件中）。

LOG 写入可以被批量化：启用 `guard.log_buffer=1`（可选，默认 `0`）时，LOG 行被追加到按请求的缓冲区 — 每个事件没有互斥锁、`flock`、`fflush` — 缓冲在请求结束时、下一条同步（BLOCK/ALLOW）行之前，或达到 64 KiB 上限（`guard.log_buffer_size`）时用一次 `fwrite` 写出。BLOCK/ALLOW 行保持同步路径（加锁 + `flock` + `fflush`）与之前完全一致，默认的 `guard.log_buffer=0` 保持逐行写入。在洪水下的 `log` 模式中，这消除了每事件的大部分系统调用开销，同时保持文件的时间顺序。

**每请求的启动开销（`RINIT`）。** 未触发任何被钩住函数的请求在 guard 中只做两项文件系统检查：对规则文件和白名单文件的 `stat()` 以发现规则变更（两次系统调用），以及在配置了 `guard.policy_dir` 时对脚本路径执行 `realpath()` 以进行目录策略查找（少量 `readlink()` 调用，路径的每个组件一次）。`guard.reload_interval=N` 将两者都移出热路径：每个 worker 最多每 N 秒执行一次 `mtime` 检查并重新解析策略路径，因此其余每个请求的 `RINIT` 都不会产生任何 guard 系统调用（在一个处理 20 个请求的 worker 上用 `strace` 实测：默认设置下 20 次 `stat()` + 20 次 `realpath()`，`reload_interval=60` 时各 1 次）。代价是延迟 — 规则变更在 N 秒内生效，而不是在下一个请求时生效；脚本路径符号链接拓扑的变更也在 N 秒内被看到 — 因此对于繁忙的进程池建议在 1–5 秒范围内选择 N，而规则很少变更且必须立即生效时保持 `0`。`guard_reload()` 从不受该间隔延迟。

## 安全注意事项

### php-guard 不是沙盒

php-guard 拦截一个**固定的**内部函数列表和 `eval()`。它记录每次调用，可以阻止其中一些。它**不是**沙盒，**不是** `disable_functions`、`open_basedir` 或 WAF 的替代品。它无法阻止通过其未 hook 的路径执行代码，有 PHP 代码执行的定向攻击者会找到绕过方式。

正确的理解是：**检测、摩擦和审计追踪**。它提高机会主义滥用的成本，使攻击可见。它不是针对定向攻击者的防御。

### `block_pattern` 是启发式，而非控制

`block_pattern` 将 POSIX 扩展正则表达式与 hook 函数的**字符串化**参数匹配。这很容易绕过。对进程执行类函数，扩展还会对参数的 **shell 归一化**副本（剥离引号、解码转义、展开 `${IFS}` — 见[规则与白名单格式](#规则与白名单格式)）进行匹配，这击败了下述经典的引号和 `${IFS}` 绕过。其余绕过仍然真实存在：

- **字符串拼接。** `exec("ls" . " -la /etc/passwd")` — 模式匹配拼接后的字符串；仅匹配 `;`、`|` 或反引号的规则不会在良性命令上触发。
- **Base64 解码。** `exec(base64_decode("..."))` — hook 触发时 `exec` 的参数是**解码后**的命令。规则是否匹配取决于解码后的字符串是否包含 shell 元字符。
- **字符构造。** `exec(chr(105).chr(100))` — 参数是 `id`，同上。
- **Shell 引用。** `exec("c'a't /etc/passwd")` — shell 看到 `cat`。PHP 看到的原始字符串（`c'a't /etc/passwd`）不会命中 `cat` 规则，但 **shell 归一化副本会命中** — 仅对七个进程函数有效。非进程 hook（`eval`、`putenv` 等）没有归一化通道。
- **`${IFS}`。** `exec("cat${IFS}/etc/passwd")` — 同样仅在进程函数的归一化通道中展开。
- **归一化盲区。** 归一化器是最佳努力的：dash 不支持 ANSI-C 引用（解码它属于过度归一化，但 fail-safe）、引号上下文交互复杂、除 `${IFS}` 外的变量完全不展开（`cat $HOME/x`、`cat ${HOME}/x`）。

**基于正则的任意 shell 命令检测不可解。**

### 推荐姿态

1. **通过目录策略对不需要 shell 执行或 `eval()` 的路径使用 `block_all`。** 上传目录、用户可写目录、生成代码路径 — 应为 `block_all`。`block_all` 在任何正则之前无条件阻止，因此无法通过参数混淆绕过。这是唯一可靠抗绕过的模式。
2. **在 FPM 池或 Apache 配置中用 `disable_functions` 配合 hook**，对于在该池中永远不应存在的函数：

   ```ini
   php_admin_value[disable_functions] = exec,system,shell_exec,passthru,proc_open,popen,pcntl_exec,dl,putenv
   ```

   `disable_functions` 在解释器级别先于 guard hook 运行。如果函数被禁用，hook 永不触发 — 这正是"永远不可用"函数所需的。`block_pattern` 是不适合的机制：正则规则太弱，无法强制"永不"。

3. **仅在 `block_all` 不可用时使用 `block_pattern`** — 通常是共享应用目录，其中应用合法调用某些 `exec()`（如 PDF 渲染器）。此时将 `block_pattern` 视为启发式，并告知操作员它是最佳努力。

4. **默认的 `guard.empty_rules_action = block` 已是 fail-closed。** 在生产 `block_pattern` 池中保持该设置。如果规则文件缺失、不可读或全部编译失败，扩展会阻断而不是静默放行。

5. **不要在生产中暴露 `guard_reload()`。** 指令 `guard.allow_runtime_reload` 默认为 `0` — 保持。用户空间调用者可以在热循环中触发文件读取和互斥锁获取。规则文件位于可信计算基路径上；没有理由让用户空间强制重新加载。

### 规则文件是可信计算基的一部分

`guard.rules_file` 和 `guard.whitelist_file` 是 `PHP_INI_SYSTEM`，可阻止 `ini_set()`。但不阻止具有文件系统写访问权限的攻击者修改文件内容。扩展在加载时强制执行其中一部分检查 — 文件以 `O_NOFOLLOW` 打开、属主/属组必须匹配 `guard.policy_owner` / `guard.policy_group`（默认 `root:root`）、拒绝全局可写及非普通文件、拒绝大于 4 MiB 的文件。即便如此，仍请确保：

- 规则文件属于 root（或管理用户）。
- 规则文件不可由 PHP worker 用户或其组写入。
- 规则目录不可由除管理员以外的任何人写入。

如果 PHP worker 能写入规则文件，攻击者可以重写规则以允许一切，然后触发重新加载。（不可读、缺失或被拒绝的规则文件会导致 `rules_count=0`，此时 fail-closed 的 `guard.empty_rules_action=block` 默认值接管。）

### 参数字符串化丢失信息

规则匹配字符串化的参数（见[规则与白名单格式](#规则与白名单格式)中的表格）。数组渲染为有界摘要（最多 8 个元素、深度 1），因此 `proc_open(['/bin/sh','-c',$cmd])` 对规则可见；但深度超过 1 的嵌套结构折叠为 `<array>`，**对象**永远不会被遍历 — 无论内容如何都显示为 `<object>`。匹配 `<object>` 或嵌套 `<array>` 的规则不匹配真实值。这是已知限制；扩展不会递归遍历深层结构。

### 日志轮转

扩展不轮转 `guard.log_file` 或 `guard.allow_log_file`。将它们放在由轮转管理的路径（logrotate、journald 派生日志或挂载的日志卷），或者设置 `guard.max_log_size` 并在外部轮转。如果两者都无，日志文件将无限增长。

日志流跨请求保持打开，并最多每秒一次按日志路径的身份（dev/inode）重新验证，因此 `logrotate` 的 `create` 在约 1 秒内被检测到，`copytruncate` 立即被检测到。因此，为了正确性不再需要 `postrotate` 重载 — 它只在外部权限更改后重新打开时才有用。

Ubuntu 软件包附带示例 `/etc/logrotate.d/php<版本>-guard` 配置片段（每日轮转，保留 14 份，压缩，`delaycompress`）；如运行 PHP-FPM 请取消 `postrotate` 重载钩子的注释。

通知器守护进程自行跟随轮转：每个 `PHPGUARD_LOG` 条目由 `tail -F` 跟随，rename/create 后按名称重新打开路径，因此轮转过程中不会丢失事件。`kill -USR1`（或 `systemctl reload php<版本>-guard-webhook-notifier` — 单元为此内置了 `ExecReload`）要求守护进程**立即重新扫描**日志规格，而不是最多等 30 秒才发现通配符新建的文件；健康的 tail 不会被重启，因此不会重复读取或重复。

`guard.max_log_size` 在文件超过配置大小时停止写入 — 这是安全阀，不能代替轮转。一旦超过阈值，扩展跳过对该路径的进一步写入，直到文件被轮转或截断。

### 每请求日志行数上限

`guard.max_log_lines_per_request` 限制每个 PHP 请求写入的 guard 日志行数。达到上限后发出一个 `TRUNCATED` 行，进一步的 hook 调用不被记录。这限制了单个请求的日志洪水损害（如攻击者循环在一个请求中调用 `putenv()` 一百万次）。

它不能防止打开许多请求的分布式攻击，每个请求都在上限以下。对此需要结合 `guard.max_log_size` 和外部日志轮转。

### WeCom 通知器进程隔离

`guard-notifier.py` 是一个读取 guard 日志并将事件转发到 WeCom webhook 的独立进程。它不是 PHP worker 进程的一部分。不要将通知器合并到 PHP 请求路径中：在进程内触发通知器的攻击者会获得与日志路径相同的限流暴露，并将通知延迟绑定到请求延迟。

通知器自身的日志解析和转发循环必须应用自己的限流和去重 — `guard-notifier.py` 中已实现，但替换它的操作员应保留该属性。

### `block_all` 是唯一抗绕过的模式

`block_all` 在任何正则被评估之前从 `guard_check_block()` 返回 1。它不能被参数混淆绕过，因为它不检查参数。任何其他涉及参数匹配的模式（`block_pattern`）都可能被控制参数的攻击者击败。

对于应用程序不需要 shell 执行的目录，通过策略文件的 `block_all` 严格强于 `block_pattern`。业务逻辑允许时优先使用它。

### 日志注入和 CRLF

`guard_escape()` 在写入日志前转义 `\n`、`\r`、`\t`、`\\`、`|`、`\0`、`<`、`>` 和 `?`，并将其他所有 C0 控制字符（0x01–0x1f）以及 DEL 写作 `\xNN` — 尤其是 ESC（`\x1b`），它是针对 `tail -f`、`less` 和 `journalctl` 的终端注入向量。这保留了 `|` 分隔字段结构，防止从包含换行的字段伪造日志记录。下游解析器不应将字段内已转义的 `\n` 序列视为记录分隔符 — 它是字面文本。字节 `0x80`–`0xff`（非 UTF-8 载荷）原样通过，因此请将日志视为字节流而非 UTF-8。

Webhook 通知器负责其自身的内容转义（如果转发原始日志行）。当前 `guard-notifier.py` 构建 WeCom markdown 并对每个插入字段进行转义（反引号、星号、方括号、圆括号），同时截断和限流 — 如更改消息格式请与 WeCom API 核实。

## 已知限制

### 未覆盖的执行汇

php-guard 钩住固定列表的内部函数和 `eval()`。以下已知执行汇**未**被钩住：

- `error_log()` — 以消息类型 1 调用时可用于 `LD_PRELOAD` 风格攻击（参见上文 "`putenv` / `LD_PRELOAD` 链"）。它太常用于普通诊断，不适合放入可阻断的钩子列表；可用 `guard.error_log_hook=1` 启用仅日志可见性。
- `FFI::cdef()` — 仅在 `php.ini` 中 `ffi.enable=true` 时可用于 web 请求。默认 `preload` 阻止它。当 `ffi.enable` 为 `true` 时扩展发出启动警告。
- `ReflectionFunction` — 反射 API，本身不是执行汇。只有与其他原语结合才可利用。
- `create_function()` — 仅 PHP 7.x；在 PHP 8.0 中移除。
- `include` / `require` 攻击者控制的文件 — 这是独立的代码执行路径，超出**可阻断**钩子的范围。`eval()` 被钩住；`include`/`require` 仅有仅日志可见性钩子 `guard.include_hook=1`。

`imap_open()`（CVE-2018-19518 — mailbox 字符串传入 c-client，后者可能调用 `rsh`/`ssh`）自 0.0.4-alpha 起**已**被钩住，只要加载了 `imap` 扩展即生效：规则匹配字符串化后的 mailbox 参数（示例见[规则与白名单格式](#规则与白名单格式)）。因此加载 `imap` 时发出的启动警告要求用规则或目录策略覆盖它，而不再将其称为未覆盖的执行汇。

**钩子列表无法完整。** 内部函数的拒绝列表总是有绕过。扩展不声称自己是沙盒或完整的执行过滤器。

### `putenv` / `LD_PRELOAD` 链

`putenv()`、`mail()` 和 `mb_send_mail()` **已**被钩住（可阻断）。`error_log()` **不可**阻断 — 它只有可选的仅日志钩子 `guard.error_log_hook=1`。链路是：

1. 攻击者调用 `putenv("LD_PRELOAD=/path/to/evil.so")`。
2. 攻击者调用 `mail()`（或 `mb_send_mail()` 或 `error_log(..., 1, ...)`）。
3. `php_mail()` 启动 `sendmail_path`，它继承 `LD_PRELOAD` 并加载 `evil.so`，在 PHP 的限制之外运行攻击者的构造函数。

`mail()` 和 `mb_send_mail()` 已被钩住，因此两个步骤在 guard 日志中均可见；在阻断模式下，链会在任一步骤断开（`putenv` 不会命中攻击者的白名单，且 `mail` 调用可被第 5 参数规则阻断）。启用 `guard.error_log_hook=1` 后，`error_log(..., 1, ...)` 变体至少会被记录；它永远不会被阻断。在 `guard.redact_putenv=1`（默认）下，记录的 `putenv()` 行显示的是值的 ERE 形态（对 `/tmp/evil.so` 而言是 `[a-z/.]{12}`）而非库路径，因此载荷本身不会进入日志 — 规则匹配不受影响。

当三个条件同时成立时，该链可从 web SAPI（FPM、Apache mod_php、CGI）利用：`putenv()` 可调用、`sendmail_path` 处存在 sendmail 兼容二进制、攻击者可将 `.so` 写入可读路径。

因为 `putenv()` 被钩住，`block_all` 和 `block_pattern`（带匹配 `putenv` 的规则）**确实**在第 1 步断开链。缺口是：基于模式的规则可能错过 `putenv` 调用，如果攻击者混淆其参数。对不需要 `putenv` 的目录推荐 `block_all`。

### 参数字符串化

规则匹配参数的字符串化表示，而非真实值。参见[规则与白名单格式](#规则与白名单格式)中的表格。数组渲染为有界摘要（最多 8 个元素、深度 1）— 足以覆盖 `proc_open`/`pcntl_exec` 的 argv，但嵌套数组折叠为 `<array>`，**对象**始终显示为 `<object>` 且不会被遍历。

### 失败的正则被静默忽略

如果规则行上的 `regcomp()` 失败，发出警告并忽略该规则。如果文件中的所有规则都编译失败，`rules_count` 变为 0 并适用 `guard.empty_rules_action`。在默认 `empty_rules_action=block` 下 fail-closed（阻断）。遗留的 `allow` 值会静默禁用阻断。条件校验（未知字段、未闭合引号、多余 token）拒绝的行同样适用。

### 自动重载时机

当文件 `mtime` 变化时，规则和白名单在 `RINIT` 中重新加载。写文件与下一个请求的 `RINIT` 之间存在窗口，期间新规则尚未激活。也存在竞态：某些文件系统上 `mtime` 分辨率粗糙（1 秒），因此快速的修改-修改循环可能被错过。目录策略仅在 `MINIT` 时加载 — 更改需要 FPM 重新加载。

设置 `guard.reload_interval=N` 后，第一个窗口在每个 worker 上扩大到最多 N 秒（间隔之间会跳过 `mtime` 检查本身）；第二个竞态保持不变，`guard_reload()` 仍然立即生效。两个文件的 mtime 在加载时被记录，因此 worker 启动后的第一个请求不会再次加载刚刚读取过的规则文件（规则警告在启动时只打印一次，而不是每个阶段各一次）。

### `assert()` 是遗留

`assert()` 因历史原因被钩住。在 PHP 7.2+ 上，它默认不将字符串参数作为代码评估（`zend.assertions` 控制编译，字符串评估在 PHP 7.2 中移除）。钩子无害但在现代 PHP 上不提供保护。不要依赖它。

### 回溯有界

回溯限制为 5 帧并忽略参数。它用于识别调用点，不用于完整的取证重建。

### `request_id` 唯一性

`request_id` **在请求的第一条被记录事件时惰性生成**（不在 `RINIT` 中） — 从未触发被钩住函数的请求不为熵抽取、时钟读取或格式化付出任何代价。设置了 `guard.incoming_request_id_header` 且头存在时，代理提供的值取代生成的 id（校验为不含日志行分隔符的可打印 ASCII、至多 128 字节，因此客户端无法伪造或拆分 guard 行）；否则使用下述格式。

生成的 id 为 `<boot16>-<rnd16>-<pid>-<纳秒>-<计数器>`：`/proc/sys/kernel/random/boot_id` 的前 16 个十六进制字符（每主机-启动唯一）、来自 `getrandom(2)` 的 64 个新鲜随机位（回退到 `/dev/urandom`）、pid、纳秒时间戳和每进程计数器。boot 段即使在降级的回退路径上也保证跨主机、跨启动的唯一性（否则两个主机上同一秒的相同 pid 会碰撞）。

该回退仅在 `getrandom(2)` 和 `/dev/urandom` 都失败时才可达 — 实际上意味着主机已损坏。此时随机段混合时间、pid、栈地址（由 ASLR 随机化）和 `rand()`，取代之前的 `time() ^ rand()`（glibc 上 `rand()` 以常量播种，可被轻易猜出），并且扩展发出一次性 `E_WARNING`（"request_id entropy degraded … falling back to weak sources"），使降级的进程可见。该回退仍非密码学安全：在这条路径上请将 `request_id` 视为关联辅助而非全局唯一主键，绝不可用作安全令牌。

### 仅日志可见性钩子（include/require、error_log）

两个 opt-in 钩子将审计追踪扩展到其余 RCE 入口路径，而不做任何阻断决策：

- **`guard.include_hook=1`** — 钩住 `zend_compile_file`，即每个 `include`/`require` 的编译步骤。每个被包含的路径会对照 (a) 内置指示符集（`"://"` — 捕获 `php://input`、`php://filter`、`data://`、`phar://`、`zip://`、远程 URL — `/tmp/`、`/dev/shm`、`/proc/`）和 (b) 函数名为 `include` 的已加载规则进行检查。命中记录为一条 `LOG` 行，函数名为 `include`，参数为路径，并带有匹配的规则或 `(include_indicator:…)`。这显示了**哪个攻击者控制的文件被执行了** — webshell 的典型入口路径 — 补充了显示 shell 随后*做了什么*的 exec 系列钩子。
- **`guard.error_log_hook=1`** — 钩住 `error_log()`（仅日志；`error_log(..., 1, ...)` 是 `putenv()`/`LD_PRELOAD` 链剩余的接收者）。每次调用记录为一条 `LOG` 行。

两者默认关闭且从不阻断，与 `guard.mode` 无关（`none` 除外，它也禁用它们）。启用后的开销：每个 include 几次 `strstr` 调用外加一次规则求值（约 1–5 µs），每次记录的调用一次日志写入。禁用时唯一开销是一次布尔检查。

主脚本本身也经过同一个钩子：启用 `guard.include_hook=1` 后，每个请求会有一条命名入口脚本的 `include` 行。可通过无白名单的放行（它是仅日志）或不启用钩子来使其静默。

## 新上限的性能

`guard.max_log_lines_per_request` 和 `guard.max_log_size` 每次日志写入增加一个整数比较，并且在启用 `guard.max_log_size` 时每次写入增加一次用于大小检查的 `fstat()` — 日志流本身按路径打开一次并保持打开（见[性能](#性能)），因此不存在每行的 open/close。`fstat()` 在本地文件系统上可以忽略。在高速率 `log` 模式下，考虑设置较低的 `max_log_lines_per_request`（如 50）以降低总写入速率。`guard.max_arg_length` 限定了每次调用最坏情况下的捕获开销（字符串化 + 转义 + 正则），在洪水场景下是更重要的上限。机密脱敏（`guard.log_request_vars`、`guard.redact_putenv`）仅作用于日志副本且仅针对形似机密的键，因此不会给规则匹配带来开销。

## 设计说明

- 白名单优先于黑名单。
- 仅当规则数达到 200 时才构建哈希表；`*`（任意函数）规则保存在旁路列表中，在哈希查找之后遍历，而不是禁用索引。
- `request_id` 在请求的第一条被记录事件时惰性生成（不在 RINIT 中），格式为 `<boot16>-<rnd16>-<pid>-<ns>-<计数器>`（boot_id 前缀 + 通过 `getrandom(2)`/`/dev/urandom` 获得的 64 随机位；弱回退混合 pid、栈地址和 `rand()` 并警告一次），并在 RSHUTDOWN 中释放。设置了 `guard.incoming_request_id_header` 时由代理/APM 的值（经严格校验）取代。
- 请求上下文（`$_SERVER` 值）按被记录的事件惰性解析（`ensure_server_loaded()`）；没有 hook 调用、没有日志行的请求不会触及任何超全局变量或熵源。
- Hook 分发是 MINIT 时安装的直接 `zif_handler` 替换（`zend_compile_string`/`zend_compile_file` 同样为指针替换）— 不覆盖 `zend_execute_ex`，因此 Zend VM/JIT 优化保持启用。
- 目录策略在 `RINIT` 中每请求解析一次并存入模块全局（`guard.mode`、`guard.allow_log_file`）；被钩住的调用通过普通全局读取获取 — 没有每次调用的前缀遍历。当 `guard.reload_interval > 0` 时，脚本路径的 `realpath()` 结果按脚本路径缓存（8 个条目），缓存最多每个间隔清空一次，从而将符号链接拓扑变化的滞后限制在该间隔之内。
- `guard.reload_interval` 同时限制规则/白名单 `mtime` 检查的频率：每个进程保存上次检查的 `CLOCK_MONOTONIC` 时间戳（原子变量；通过 compare-exchange 让一个 ZTS 线程执行检查），每条加载路径 — `MINIT`、自动重新加载和 `guard_reload()` — 都会重新开始计时窗口。文件 mtime 在加载时记录，因此 `MINIT` 之后的第一个 `RINIT` 不再重新读取规则文件。
- `pcntl_fork()` 以透明方式被挂钩：在子进程中丢弃继承的请求 LOG 缓冲区副本，因此缓冲的 LOG 行永远不会被两个进程各写一次。该挂钩中不进行规则求值，也不记录日志。
- 可选的 `guard.log_buffer=1`（64 KiB 上限）将 LOG 行按请求缓冲并成批写入；默认每行同步写入，BLOCK/ALLOW/TRUNCATED 始终保持同步。
- HTTP 头按请求缓存：缓存在请求首次评估 `header`/`user_agent` 条件时惰性构建，在 RSHUTDOWN 中释放；规则不需要头的请求永远不会构建它。
- 参数和规则中的特殊字符在记录前会被转义（所有 C0 控制字符和 DEL 写作 `\xNN`）。
- 进程函数调用被匹配两次（原始与 shell 归一化的参数串），且仅在 `block_pattern` 模式下；在 `log`/`block_all` 中归一化副本不被使用，该通道被跳过。两个通道均受 `guard.max_arg_length` 约束。归一化器中的解码步骤仅在命令包含解码器（`base64`/`base32`/`xxd -r`/`openssl … -d`、`rev`，或带有内联代码标志的解释器）时运行，从不执行任何内容，并且有界：每段文本 4 个 token 和 8 个嵌入串，嵌套深度 3，每个数据块 8 KiB 解压输出，每次调用 32 KiB 追加载荷；解码出的文本只会被追加到匹配主题中 — 从不执行或记录。
- 机密脱敏从不作用于匹配器：规则看到的是原始的字符串化参数，ERE 形态仅为日志副本生成。
- ZTS 互斥锁保护所有规则表的修改与查找；不加锁读取的标志（`guard_need_headers`、`guard_need_bt_file`、`guard_include_rules_present`、一次性的 `openlog()` 标志）为 C11 原子量。
- 额外的始终可用互斥锁序列化进程内的日志写入。
- 模块注册为 `"guard"`。
- `guard.rules_file`、`guard.whitelist_file` 和 `guard.policy_dir` 是**可信计算基**路径。不可由 PHP worker 用户写入。`PHP_INI_SYSTEM` 阻止 `ini_set()`，但不阻止已经具有代码执行的攻击者的文件系统写入访问。加载器自身对这些文件强制执行 `O_NOFOLLOW`、属主/属组与全局可写检查以及 4 MiB 大小上限 — 对策略目录本身也执行相同的属主/权限检查。
- `block_all` 是唯一不被参数混淆绕过的模式。
- `guard_reload()` 有意默认禁用（`allow_runtime_reload=0`），以便用户空间代码无法触发重新加载。
- 日志轮转是操作员的责任；扩展不轮转（软件包附带 logrotate 示例）。

---

完整实现请参见上文的[源码结构](#源码结构)表 — `guard.c`、`guard_log.c`、`guard_policy.c`、`guard_rules.c` 及其头文件 — 以及仓库中的 `config.m4`、`build.sh`、`Makefile`、`tools/package.sh`、`packaging/` 和 `guard-notifier.py`。

APT 仓库来源：https://github.com/wieslawgolec/php-guard-apt

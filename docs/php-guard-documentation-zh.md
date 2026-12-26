# php-guard — PHP 安全防护扩展

**版本 0.0.1-alpha**（首次发布）  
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

扩展已针对 8.6（当前 GA）和 8.7 git master 进行测试。

## 功能特性

- 钩住列出的危险函数和 `eval()`。
- 三种主要运行模式外加显式 `none`/`disabled` 状态。
- 通过 `policy.d/` 实现目录策略（INI 风格文件按路径前缀覆盖模式和 allow-log；最长匹配优先）。
- 每请求日志行数上限（`guard.max_log_lines_per_request`，默认 1000）；达到上限后发出一个 `TRUNCATED` 行，后续行被抑制。
- 日志文件大小上限（`guard.max_log_size`，默认 104857600 = 100 MiB）；超过上限后跳过写入并发出一次警告，直到文件被轮转。
- `guard_reload()` 由 `guard.allow_runtime_reload` 控制（默认 `0`）。
- 当 `ffi.enable=true`，或加载了 `imap` / `mailparse` 时发出启动警告（这些是 hook 列表未覆盖的绕过面 — 参见已知限制）。
- `guard.empty_rules_action`（`allow` / `block` / `log`）控制无可用规则时的行为。
- 可选的独立允许日志文件。
- 规则文件 mtime 变化时自动重新加载（在 RINIT 中检查）。
- 小规则集快速路径；≥ 200 条规则时使用哈希索引。
- ZTS 构建下的规则访问线程安全（互斥锁保护）。
- 额外的进程级互斥锁用于序列化日志写入。
- 改进的转义（`\n`、`\r`、`\t`、`\\`、`|`、`\0`、`<`、`>`、`?`）。
- 正则编译失败时发出警告（规则被忽略）。
- 可选企业微信 Webhook 通知器（支持去重、批量与限流处理）。
- 默认规则路径：`/etc/php-guard/<PHP_MAJOR.MINOR>/rules.conf`
- 默认策略目录：`/etc/php-guard/<PHP_MAJOR.MINOR>/policy.d`
- 默认日志路径：`/var/log/php-<PHP_MAJOR.MINOR>-guard.log`

## 安装

### APT 仓库（推荐）

- **仓库 URL：** https://wieslawgolec.github.io/php-guard-apt
- **签名密钥：** https://wieslawgolec.github.io/php-guard-apt/KEY.gpg
- **包名：** `phpX.Y-guard`（例如 `php8.6-guard`）— 提供虚拟包 `php-guard`
- 支持 Ubuntu：22.04 (`jammy`)、24.04 (`noble`)、26.04 (`resolute`)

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

默认 `guard.mode=log` 安全。生产 `block_pattern` 请设置 `guard.empty_rules_action=block`。详见 [安全注意事项](#安全注意事项)。

### 从源码构建

```bash
phpize
./configure --enable-guard
make -j"$(nproc)"
sudo make install
```

或使用 `build.sh`。安装 `guard.so` 并通过 `phpenmod` 启用。

## 配置

### php.ini

```ini
extension=guard.so

guard.log_file=/var/log/php-8.6-guard.log
guard.rules_file=/etc/php-guard/8.6/rules.conf
guard.whitelist_file=
guard.allow_log_file=
guard.policy_dir=/etc/php-guard/8.6/policy.d
guard.policy_owner=root
guard.policy_group=root
guard.mode=log
guard.backtrace=0
guard.empty_rules_action=block
guard.allow_runtime_reload=0
guard.max_log_lines_per_request=1000
guard.max_log_size=104857600
```

所有设置为 `PHP_INI_SYSTEM`。目录级覆盖通过策略文件实现。

默认值：

- `guard.policy_owner` / `guard.policy_group` → `root`
- `guard.allow_runtime_reload` → `0`（禁用）
- `guard.max_log_lines_per_request` → `1000`
- `guard.max_log_size` → `104857600`（100 MiB）
- `guard.empty_rules_action` → `block`

| 值      | 行为                                          | 推荐用于                                             |
|---------|-----------------------------------------------|------------------------------------------------------|
| `allow` | 允许调用（默认，遗留）                        | 仅用于保持原有兼容性                                 |
| `block` | 以 `(no_rules)` 规则阻止调用                  | **生产** 环境的 `block_pattern` 部署                 |
| `log`   | 以 `(no_rules)` 记录并允许                    | 分阶段部署 — 观察空规则集的频率                      |

`guard.allow_runtime_reload` — 若为 `1`，`guard_reload()` 按需重新加载规则。默认 `0`（警告并返回 `false`）。保持禁用 — 规则文件位于可信计算基路径。

`guard.max_log_lines_per_request` — 限制每个请求的日志行数。达到上限后发出一个 `TRUNCATED` 行，后续调用不被记录。`0` 禁用上限。

`guard.max_log_size` — 文件超过大小时跳过写入（一次警告）。扩展不轮转日志。

## 目录策略

位于 `guard.policy_dir`（默认 `/etc/php-guard/<版本>/policy.d`）。INI 格式：

```ini
path=/var/www/uploads
guard.mode=block_all
guard.allow_log_file=/var/log/php-guard-uploads.log
```

- 最长匹配路径前缀优先。
- 仅在 MINIT 加载（更改需要重新加载 FPM）。
- 检查所有者/组权限（`policy_owner`/`policy_group`）。
- 策略目录不得位于 `DOCUMENT_ROOT` 内。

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
函数名  参数模式  [field=pattern ...]
```

- 第一个 token：函数名或 `*`（通配）。
- 第二个 token：参数模式（POSIX ERE），或 `*` 跳过参数检查。
- 后续 token：可选条件。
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
```

匹配语义（规则和白名单均适用）：

1. 匹配函数名（除非为 `*`）。
2. 匹配参数正则（除非为 `*`）。
3. 对每个写出的条件：模式恰好为 `*` 则忽略；所需字段缺失则不匹配；否则进行 glob 匹配（`fnmatch`，不带 `FNM_PATHNAME`）。
4. 白名单仍优先于阻断规则。

未知字段名为加载时解析错误（避免拼写错误静默失效约束）。现有两字段规则无需修改即可加载。

白名单条目优先于同函数的黑名单匹配（当存在文件/头条件时同样适用）。

## 日志格式

```
[2026-12-24 15:00:00] | 12345 | 12345-1703250000123456 | 192.168.1.100 | example.com | /index.php | GET | Mozilla/5.0 | exec | ls \| grep foo | /var/www/app.php:42 | BLOCK	(.*)(;|\||&&|\$\(|`)(.*)	@index.php:12 >> handle@/var/www/app.php:38 >> exec@/var/www/app.php:42
```

12 个 `|` 分隔字段；最后字段含三个制表符分隔值：`action`、`rule`、`backtrace`。

转义：`\n`、`\r`、`\t`、`\\`、`|`、`\0`、`<`、`>`、`?`。

## 企业微信通知器

参见 `guard-notifier.py`。独立进程 — 不要合并到 PHP 请求路径。

## 性能

| 操作                          | 大约开销          | 说明 |
|-------------------------------|-------------------|------|
| 无钩子调用的请求              | ~0                | 不进入钩子 |
| 允许的调用（仅日志）          | 10–20 µs          | 主日志写入 |
| 阻止的调用 + 回溯             | 30–60 µs          | 仅当 `backtrace=1` |
| 规则检查（< 200 条）          | 1–5 µs            | 线性扫描 |
| 规则检查（≥ 200 条）          | ~1 µs + k×regexec | 哈希查找 |

新上限增加整数比较和 `fstat()` — 本地文件系统可忽略。

## 安全注意事项

### php-guard 不是沙盒

php-guard 拦截一个**固定的**内部函数列表和 `eval()`。它记录每次调用，可以阻止其中一些。它**不是**沙盒，**不是** `disable_functions`、`open_basedir` 或 WAF 的替代品。它无法阻止通过其未 hook 的路径执行代码，有 PHP 代码执行的定向攻击者会找到绕过方式。

正确的理解是：**检测、摩擦和审计追踪**。它提高机会主义滥用的成本，使攻击可见。它不是针对定向攻击者的防御。

### `block_pattern` 是启发式，而非控制

`block_pattern` 将 POSIX 扩展正则表达式与 hook 函数的**字符串化**参数匹配。这很容易绕过。针对典型 `exec` 规则（如 `exec  (.*)(;|\||&&|\$\(|`)(.*)`）的具体绕过示例：

- **字符串拼接。** `exec("ls" . " -la /etc/passwd")` — 模式匹配拼接后的字符串；仅匹配 `;`、`|` 或反引号的规则不会在良性命令上触发。
- **Base64 解码。** `exec(base64_decode("..."))` — hook 触发时 `exec` 的参数是**解码后**的命令。规则是否匹配取决于解码后的字符串是否包含 shell 元字符。
- **字符构造。** `exec(chr(105).chr(100))` — 参数是 `id`，同上。
- **Shell 引用。** `exec("c'a't /etc/passwd")` — shell 看到 `cat`。PHP 看到 `c'a't /etc/passwd`，匹配 `cat` 的规则不会触发。
- **`${IFS}`。** `exec("cat${IFS}/etc/passwd")` — 相同问题。

**基于正则的任意 shell 命令检测不可解。**

### 推荐姿态

1. **通过目录策略对不需要 shell 执行或 `eval()` 的路径使用 `block_all`。** 上传目录、用户可写目录、生成代码路径 — 应为 `block_all`。`block_all` 在任何正则之前无条件阻止，因此无法通过参数混淆绕过。这是唯一可靠抗绕过的模式。
2. **在 FPM 池或 Apache 配置中用 `disable_functions` 配合 hook**，对于在该池中永远不应存在的函数：

   ```ini
   php_admin_value[disable_functions] = exec,system,shell_exec,passthru,proc_open,popen,pcntl_exec,dl,putenv
   ```

   `disable_functions` 在解释器级别先于 guard hook 运行。如果函数被禁用，hook 永不触发 — 这正是"永远不可用"函数所需的。`block_pattern` 是不适合的机制：正则规则太弱，无法强制"永不"。

3. **仅在 `block_all` 不可用时使用 `block_pattern`** — 通常是共享应用目录，其中应用合法调用某些 `exec()`（如 PDF 渲染器）。此时将 `block_pattern` 视为启发式，并告知操作员它是最佳努力。

4. **在生产 `block_pattern` 池中设置 `guard.empty_rules_action = block`。** 如果规则文件缺失、不可读或所有规则编译失败，默认 `allow` 会静默禁用保护。`block` 是安全的选择。

5. **不要在生产中暴露 `guard_reload()`。** 指令 `guard.allow_runtime_reload` 默认为 `0` — 保持。用户空间调用者可以在热循环中触发文件读取和互斥锁获取。规则文件位于可信计算基路径上；没有理由让用户空间强制重新加载。

### 规则文件是可信计算基的一部分

`guard.rules_file` 和 `guard.whitelist_file` 是 `PHP_INI_SYSTEM`，可阻止 `ini_set()`。但不阻止具有文件系统写访问权限的攻击者修改文件内容。确保：

- 规则文件属于 root（或管理用户）。
- 规则文件不可由 PHP worker 用户或其组写入。
- 规则目录不可由除管理员以外的任何人写入。

如果 PHP worker 能写入规则文件，攻击者可以重写规则以允许一切，然后触发重新加载。

### 参数字符串化丢失信息

规则匹配字符串化的参数。映射：

| 参数类型 | 表示                          |
|----------|-------------------------------|
| string   | 其字节                        |
| int      | 十进制数字                    |
| float    | 十进制（通过 `serialize_precision`） |
| bool     | `true` / `false`              |
| null     | `null`                        |
| array    | `<array>`                     |
| object   | `<object>`                    |
| reference| `<reference>`                 |

匹配 `<object>` 或 `<array>` 的规则不匹配真实值。两个包含相同 shell 命令的数组不会被检查 — 它们会显示为 `<array>`。这是已知限制；扩展不会递归遍历数组或对象。

### 日志轮转

扩展不轮转 `guard.log_file` 或 `guard.allow_log_file`。将它们放在由轮转管理的路径（logrotate、journald 派生日志或挂载的日志卷），或者设置 `guard.max_log_size` 并在外部轮转。如果两者都无，日志文件将无限增长。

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

`guard_escape()` 在写入日志前转义 `\n`、`\r`、`\t`、`\\`、`|`、`\0`、`<`、`>` 和 `?`。这保留了 `|` 分隔字段结构，防止从包含换行的字段伪造日志记录。下游解析器不应将字段内已转义的 `\n` 序列视为记录分隔符 — 它是字面文本。

Webhook 通知器负责其自身的内容转义（如果转发原始日志行）。当前 `guard-notifier.py` 截断并限流但不重新转义 — 请与 WeCom API 验证内容字段是否按 HTML 或 markdown 解析。

## 已知限制

### 未覆盖的执行汇

php-guard 钩住固定列表的内部函数和 `eval()`。以下已知执行汇**未**被钩住：

- `mail()`、`mb_send_mail()`、`error_log()` — 都可用于 `LD_PRELOAD` 风格攻击（参见下文 "`putenv` / `LD_PRELOAD` 链"）。
- `imap_open()` — CVE-2018-19518 风格的 RCE，通过构造的邮箱字符串。
- `FFI::cdef()` — 仅在 `php.ini` 中 `ffi.enable=true` 时可用于 web 请求。默认 `preload` 阻止它。当 `ffi.enable` 为 `true` 时扩展发出启动警告。
- `ReflectionFunction` — 反射 API，本身不是执行汇。只有与其他原语结合才可利用。
- `create_function()` — 仅 PHP 7.x；在 PHP 8.0 中移除。
- `include` / `require` 攻击者控制的文件 — 这是独立的代码执行路径，超出扩展范围。`eval()` 被钩住；`include`/`require` 未。

**钩子列表无法完整。** 内部函数的拒绝列表总是有绕过。扩展不声称自己是沙盒或完整的执行过滤器。

### `putenv` / `LD_PRELOAD` 链

`putenv()` **已**被钩住。`mail()`、`mb_send_mail()` 和 `error_log()` **未**。链路是：

1. 攻击者调用 `putenv("LD_PRELOAD=/path/to/evil.so")`。
2. 攻击者调用 `mail()`（或 `mb_send_mail()` 或 `error_log(..., 1, ...)`）。
3. `php_mail()` 启动 `sendmail_path`，它继承 `LD_PRELOAD` 并加载 `evil.so`，在 PHP 的限制之外运行攻击者的构造函数。

当三个条件同时成立时，该链可从 web SAPI（FPM、Apache mod_php、CGI）利用：`putenv()` 可调用、`sendmail_path` 处存在 sendmail 兼容二进制、攻击者可将 `.so` 写入可读路径。

因为 `putenv()` 被钩住，`block_all` 和 `block_pattern`（带匹配 `putenv` 的规则）**确实**在第 1 步断开链。缺口是：基于模式的规则可能错过 `putenv` 调用，如果攻击者混淆其参数。对不需要 `putenv` 的目录推荐 `block_all`。

### 参数字符串化

规则匹配参数的字符串化表示，而非真实值。参见安全注意事项中的表格。`array` 和 `object` 参数显示为 `<array>` / `<object>`，不被遍历。匹配 `<object>` 的规则不匹配真实值。

### 失败的正则被静默忽略

如果规则行上的 `regcomp()` 失败，发出警告并忽略该规则。如果文件中的所有规则都编译失败，`rules_count` 变为 0 并适用 `guard.empty_rules_action`。在 `block_pattern` 且 `empty_rules_action=allow` 的情况下，这会静默禁用阻止。**生产环境设置 `empty_rules_action=block`。**

### 自动重载时机

当文件 `mtime` 变化时，规则和白名单在 `RINIT` 中重新加载。写文件与下一个请求的 `RINIT` 之间存在窗口，期间新规则尚未激活。也存在竞态：某些文件系统上 `mtime` 分辨率粗糙（1 秒），因此快速的修改-修改循环可能被错过。目录策略仅在 `MINIT` 时加载 — 更改需要 FPM 重新加载。

### `assert()` 是遗留

`assert()` 因历史原因被钩住。在 PHP 7.2+ 上，它默认不将字符串参数作为代码评估（`zend.assertions` 控制编译，字符串评估在 PHP 7.2 中移除）。钩子无害但在现代 PHP 上不提供保护。不要依赖它。

### 回溯有界

回溯限制为 5 帧并忽略参数。它用于识别调用点，不用于完整的取证重建。

### `request_id` 唯一性

`request_id` 生成为 `pid-纳秒-计数器`。每进程每请求唯一，但不同主机上的两个 worker 在时钟对齐且计数器碰巧匹配的情况下，可能为同一纳秒生成相同的 `request_id`。将 `request_id` 视为关联辅助，而非全局唯一主键。

### 新上限的性能

`guard.max_log_lines_per_request` 和 `guard.max_log_size` 每次日志写入增加一个整数比较，每次 `guard_open_log()` 调用增加一次 `fstat()`。在本地文件系统上每次写入的 `fstat()` 可以忽略，但每次 hook 调用增加一次系统调用。在高速率 `log` 模式下，考虑设置较低的 `max_log_lines_per_request`（如 50）以降低总写入速率。

## 设计说明

- 白名单优先于黑名单。
- 仅当规则数达到 200 时才构建哈希表。
- `request_id` 在 RINIT 中生成为 `pid-纳秒-计数器`。
- 参数和规则中的特殊字符在记录前会被转义。
- ZTS 互斥锁保护所有规则表的修改与查找。
- 额外的始终可用互斥锁序列化进程内的日志写入。
- 模块注册为 `"guard"`。
- `guard.rules_file`、`guard.whitelist_file` 和 `guard.policy_dir` 是**可信计算基**路径。不可由 PHP worker 用户写入。`PHP_INI_SYSTEM` 阻止 `ini_set()`，但不阻止已经具有代码执行的攻击者的文件系统写入访问。
- `block_all` 是唯一不被参数混淆绕过的模式。
- `guard_reload()` 有意默认禁用（`allow_runtime_reload=0`），以便用户空间代码无法触发重新加载。
- 日志轮转是操作员的责任；扩展不轮转。

---

完整实现请参见仓库中的 `guard.c`、`config.m4`、`build.sh`、`Makefile`、`tools/package.sh`、`packaging/` 以及 `guard-notifier.py`。

APT 仓库来源：https://github.com/wieslawgolec/php-guard-apt

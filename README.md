# AdGuard Home DNS 分流规则

聚合 12 个来源，生成 [AdGuard Home 上游配置](<AdGuardHome-dnslist(by cmzj).yaml>)。文件沿用原订阅名，内容是上游 DNS 文本。使用前请确保 AdGuard Home 所在环境能访问两个本地 DNS 服务。

| 匹配结果 | 上游 |
| --- | --- |
| direct | 127.0.0.1:6053 |
| proxy | 127.0.0.1:5335 |
| 未命中或通过 # 恢复默认 | 仅 127.0.0.1:5335，由 sources.yaml 的 default_target 指定 |

## 本地运行

在仓库根目录使用 uv 和 Python 3.12 或更高版本。

    uv sync --locked
    uv run --locked python -m pytest -q
    uv run --locked python -m agh_rules --output workdir/preview.txt
    uv run --locked python -m agh_rules

最后一条命令更新根目录的订阅文件。可用 --config、--output 和 --report 指定配置、产物和统计文件路径。加上 --verify-fallback 会复用同一批下载数据，检查补缺源是否改变已有明确分流。

GitHub Actions 每日 UTC 02:00、手动触发、PR 及 main 上的代码或配置变更都会运行静态检查、测试、真实构建和补缺校验，并上传订阅与报告。仅 main 分支的非 PR 运行会提交有变化的订阅文件。

## 添加来源

在 [sources.yaml](sources.yaml) 的 sources 下追加条目。name 唯一，url 指向 UTF-8 文件，encoding 可选 utf8 或 base64。target 指定普通规则去向。包含例外规则时还需指定 exception_target。priority 越大越优先，exception_priority 默认继承 priority。

| format | 支持的规则 |
| --- | --- |
| plain | 每行一个域名，匹配自身及子域名 |
| dnsmasq | server=/域名/上游，允许多个域名，目标由配置指定 |
| clash-classical | YAML payload 中的 DOMAIN 和 DOMAIN-SUFFIX |
| clash-domain | YAML payload 中的裸域名、+.域名、.域名 |
| clash-domain-text | MetaCubeX 逐行文本。裸域名只匹配自身，+. 匹配自身和子域名，前导点只匹配子域名 |
| hosts | IP 后的主机名和别名，精确匹配 |
| autoproxy | GFWList 域名锚点、例外和简单 URL |
| adblock | 带边界的域名锚点、例外和简单 URL |

域名经 UTS #46 和 IDNA 处理。只有明确设置 allow_tld 的来源接受单标签，当前仅对 dnsmasq 源开启。正则、关键词、IP、元素过滤和带修饰符的规则不会自动扩展到整个域名。

## 匹配策略

每个来源的 merge 决定合并顺序，从高到低分为三层。

| merge | 来源与行为 |
| --- | --- |
| override | 两份手写表优先级 100。手写后缀覆盖低层子域名及例外，手写精确规则只管本身 |
| normal（默认） | AutoProxy 例外 80，dnsmasq、GFWList 和 Loukky 60，其余 50。包含 Loyalsoldier Direct、MetaCubeX 海外和 AI 分类 |
| fallback | blackmatrix7 ChinaMax 和 Global 只补尚未分流的范围。两者均为 10 |

同层先匹配更具体的域名。同一域名分别处理自身和子域名，按 priority 裁决，平局使用 tie_break。比如手写 google.com 代理后缀现在也覆盖第三方 adservice.google.com 直连例外。若要保留例外，可在手写直连表加入该子域名，或将手写来源的 merge 改为 normal。报告的 shadowed_scopes 统计被更高层父域名覆盖的匹配范围数。所有来源均须通过数量检查，包括补充表。

例如 cn 走 direct 时，googleapis.cn 仍可走 proxy。精确规则会在必要时生成配套的通配符规则，使下级名称恢复父级策略。没有父级策略时使用 # 恢复默认上游。输出每行最多分组 200 条。

全局 mode 可按来源覆盖，影响 AutoProxy 和 Adblock 的有损转换。

- strict 只接受带域名锚点和结尾分隔符的受支持规则。当前 GFWList 大量省略结尾分隔符，直接切换会触发数量保护。
- balanced 默认按 AutoProxy 列表惯例接受省略分隔符的锚点和裸域名，将没有路径条件的简单 URL 转换为精确主机名。
- permissive 还允许部分路径与端口条件被丢弃，会扩大匹配范围。

## 检查更新

本地构建报告 workdir/report.json 在成功运行后生成，CI 将其与订阅文件一起上传为构建产物。accepted 包含 approximate，unique 按域名与匹配类型去重。冲突记录按主机和子域范围分别计数，位置采用文本行号或 YAML payload 序号，从 1 开始。direct、proxy、default 统计输出项，包含通配符。

下载失败、无可用规则、去重后低于来源 min_rules 或输出低于 min_output 都会终止构建，保留原订阅文件。调整阈值前请检查来源内容与跳过原因。

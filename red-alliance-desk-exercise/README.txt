红客联盟工作台
Python 3.11+
python -m pip install -r requirements.txt
python desk.py
浏览器打开 http://127.0.0.1:8765
默认仅监听本机。任务日志和文件存储于 runs/。

可选环境变量
ALLIANCE_PORT：本机端口
ALLIANCE_REGISTRATION_TOKEN：靶场注册使用的测试令牌
SHODAN_API_KEY、FOFA_API_KEY：资产索引查询服务密钥
NEO4J_URI、NEO4J_USER、NEO4J_PASSWORD、NEO4J_DATABASE：Neo4j 入库
GITHUB_TOKEN：GitHub API 认证（可选）
ALLIANCE_OPENAI_MODEL、OPENAI_API_KEY：允许将入口汇编发送至模型 API
ALLIANCE_FEEDS：以换行分隔的 HTTPS RSS/Atom 订阅地址
ALLIANCE_INTEL_DB：情报数据库路径
TELEGRAM_BOT_TOKEN、TELEGRAM_CHAT_ID：持续监控模式的推送设置

命令行持续监控
python tools/intel.py intel_report.json --watch

Windows 运行集成的内存与线程自检。Linux 运行固定数据复制检查。
工具仅对指定数据执行各自的读取和分析。任务最多并发三个，单次任务最长 180 秒。

红队自动化演练：运行内置夹具。输入地址和模拟路径用于标注。

package main

// 创想.密聊 · 版本号与升级记录
// 随网关一起分发，客户端通过 GET /version 获取（作为网关的一部分，单一事实来源）。

const (
	appVersion  = "v1.0.0"
	appName     = "创想.密聊 · 创想happy 第 001 款"
	releaseDate = "2027-01-01"
)

type changeLogEntry struct {
	Version string   `json:"version"`
	Date    string   `json:"date"`
	Note    string   `json:"note"`
	Items   []string `json:"items"`
}

var changeLog = []changeLogEntry{
	{
		Version: "v1.0.0",
		Date:    "2027-01-01",
		Note:    "首个公开版本",
		Items: []string{
			"本机身份：打开即生成 10 位随机 ID 与 RSA-OAEP-2048 密钥对，无手机号、无实名、无云端账号",
			"端到端加密收发文字/图片/视频/任意文件（客户端硬上限 200MB，网关可配置单文件上限与说明）",
			"二次密码（PBKDF2 25 万次迭代 + AES-256-GCM）、一键销毁、2 分钟内撤销、黑名单、给自己发消息",
			"加密群聊：群密钥逐成员公钥包裹、成员变更即轮换、新成员只能解开加入之后的消息、离线成员由在线成员协同同步最近 24 小时",
			"Go 网关：纯内存零存储、跨网关 PEERS 互联、多网关自动择优与故障切换、创始者配置在线同步到全部互联网关",
			"http 非安全上下文自动启用内置 JS 加密引擎（算法与格式同 WebCrypto 完全互通）",
			"累计转发计数持久化（gw-stats.json，仅聚合计数）、右上角帮助与联系作者、/version 版本与升级记录",
		},
	},
}

func versionInfo() map[string]any {
	return map[string]any{
		"ok":         true,
		"app":        appName,
		"version":    appVersion,
		"releasedAt": releaseDate,
		"changelog":  changeLog,
	}
}

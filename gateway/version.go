package main

// 创想.密聊 · 版本号与升级记录
// 随网关一起分发，客户端通过 GET /version 获取（作为网关的一部分，单一事实来源）。

const (
	appVersion  = "v1.2.2"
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
		Version: "v1.2.2",
		Date:    "2027-01-01",
		Note:    "图片大图查看 · 网关状态一键直达",
		Items: []string{
			"图片消息支持点击查看大图：全屏查看器，点击空白处/Esc/关闭按钮退出",
			"右上角网关状态徽章可点击：一键跳转到网关配置，查看各网关在线状态与延迟、添加/移除网关",
		},
	},
	{
		Version: "v1.2.1",
		Date:    "2027-01-01",
		Note:    "界面统一 · 自定义消息框",
		Items: []string{
			"取消浏览器原生 confirm/prompt 弹框，全部改为品牌风格自定义消息框：统一标题、正文、确认/取消按钮，危险操作红色实底警示",
			"消息框支持回车确认、Esc 取消、点击遮罩取消；修改备注改为自定义输入框",
		},
	},
	{
		Version: "v1.2.0",
		Date:    "2027-01-01",
		Note:    "会话销毁 · 群聊退出与解散",
		Items: []string{
			"会话详情支持销毁会话：好友会话一键销毁本地加密聊天记录（好友关系与公钥保留）",
			"群聊销毁会话：普通成员退出群聊并销毁本群全部记录，群主自动轮换群密钥防退群者继续窃听",
			"群主可解散群聊：解散通知（G_DISBAND）送达全部成员并各自销毁本群记录，离线成员上线后自动补发",
		},
	},
	{
		Version: "v1.1.0",
		Date:    "2027-01-01",
		Note:    "表情包发送 · 网关上限动态展示",
		Items: []string{
			"新增表情包发送：内置表情 + 自定义图片表情（≤2MB，只存本机），与普通消息一样端到端加密、可撤销、支持离线补发",
			"发送上限按真实情况展示：不再写死 ≤200MB，输入区实时显示当前网关配置的单文件上限（取自网关参数）",
			"可执行文件内置版本号：--version 参数、启动日志与 Windows 文件属性均显示版本（version.go 单一来源）",
			"部署形态统一为默认单网关（38602）：start 脚本、文档与构件库直链同步更新；自建多网关互联（PEERS）保留为可选能力",
		},
	},
	{
		Version: "v1.0.0",
		Date:    "2027-01-01",
		Note:    "首个公开版本",
		Items: []string{
			"本机身份：打开即生成 10 位随机 ID 与 RSA-OAEP-2048 密钥对，无手机号、无实名、无云端账号",
			"端到端加密收发文字/图片/视频/任意文件（客户端硬上限 200MB，网关可配置单文件上限与说明）",
			"二次密码（PBKDF2 25 万次迭代 + AES-256-GCM）、一键销毁、2 分钟内撤销、黑名单、给自己发消息",
			"加密群聊：群密钥逐成员公钥包裹、成员变更即轮换、新成员只能解开加入之后的消息、离线成员由在线成员协同同步最近 24 小时",
			"Go 网关：纯内存零存储、跨网关 PEERS 互联、多网关自动择优与故障切换、创世者配置在线同步到全部互联网关",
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

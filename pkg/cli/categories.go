package cli

import "strings"

// 端口分组：让扫描结果按“远程访问 / 数据库 / Web”等语义分类展示，
// 而不是一堆平铺的端口号。
var categoryOrder = []string{
	"远程访问",
	"Web 服务",
	"数据库",
	"文件共享",
	"邮件服务",
	"基础设施",
	"消息与调度",
	"监控与运维",
	"其他",
}

var categoryRank = func() map[string]int {
	rank := make(map[string]int, len(categoryOrder))
	for i, name := range categoryOrder {
		rank[name] = i
	}
	return rank
}()

var categoryByService = map[string]string{
	// 远程访问
	"ssh": "远程访问", "openssh": "远程访问", "telnet": "远程访问", "rdp": "远程访问",
	"ms-wbt-server": "远程访问", "vnc": "远程访问", "rfb": "远程访问", "x11": "远程访问",
	"winrm": "远程访问", "rlogin": "远程访问", "rsh": "远程访问", "rexec": "远程访问",
	"dropbear": "远程访问",

	// Web 服务
	"http": "Web 服务", "https": "Web 服务", "http-proxy": "Web 服务", "https-alt": "Web 服务",
	"http-alt": "Web 服务", "tomcat": "Web 服务", "jetty": "Web 服务", "nginx": "Web 服务",
	"apache": "Web 服务", "iis": "Web 服务", "weblogic": "Web 服务", "jboss": "Web 服务",
	"flask": "Web 服务", "node.js": "Web 服务",

	// 数据库
	"mysql": "数据库", "mariadb": "数据库", "postgresql": "数据库", "postgres": "数据库",
	"redis": "数据库", "mongodb": "数据库", "mssql": "数据库", "ms-sql-s": "数据库",
	"oracle": "数据库", "memcached": "数据库", "elasticsearch": "数据库", "couchdb": "数据库",
	"cassandra": "数据库", "clickhouse": "数据库", "influxdb": "数据库", "sqlserver": "数据库",

	// 文件共享
	"ftp": "文件共享", "sftp": "文件共享", "smb": "文件共享", "microsoft-ds": "文件共享",
	"netbios": "文件共享", "netbios-ssn": "文件共享", "nfs": "文件共享", "afp": "文件共享",
	"rsync": "文件共享",

	// 邮件
	"smtp": "邮件服务", "smtps": "邮件服务", "submission": "邮件服务", "imap": "邮件服务",
	"imaps": "邮件服务", "pop3": "邮件服务", "pop3s": "邮件服务", "mail": "邮件服务",

	// 基础设施
	"dns": "基础设施", "domain": "基础设施", "ldap": "基础设施", "ldaps": "基础设施",
	"kerberos": "基础设施", "radius": "基础设施", "ntp": "基础设施", "snmp": "基础设施",
	"dhcp": "基础设施", "tftp": "基础设施", "syslog": "基础设施", "sunrpc": "基础设施",
	"msrpc": "基础设施",

	// 消息与调度
	"amqp": "消息与调度", "rabbitmq": "消息与调度", "kafka": "消息与调度", "zookeeper": "消息与调度",
	"etcd": "消息与调度", "pulsar": "消息与调度", "nats": "消息与调度", "mqtt": "消息与调度",
	"activemq": "消息与调度",

	// 监控与运维
	"docker": "监控与运维", "kubernetes": "监控与运维", "prometheus": "监控与运维",
	"grafana": "监控与运维", "jenkins": "监控与运维", "sonarqube": "监控与运维",
	"jupyter": "监控与运维", "webmin": "监控与运维", "kubelet": "监控与运维",
	"consul": "监控与运维", "nomad": "监控与运维", "zabbix": "监控与运维",
}

var categoryByPort = map[int]string{
	21: "文件共享", 22: "远程访问", 23: "远程访问",
	3389: "远程访问", 5900: "远程访问", 5901: "远程访问", 5985: "远程访问", 5986: "远程访问",

	80: "Web 服务", 443: "Web 服务", 8000: "Web 服务", 8008: "Web 服务",
	8080: "Web 服务", 8081: "Web 服务", 8082: "Web 服务", 8083: "Web 服务",
	8084: "Web 服务", 8085: "Web 服务", 8087: "Web 服务", 8088: "Web 服务",
	8089: "Web 服务", 8443: "Web 服务", 8888: "Web 服务", 8889: "Web 服务",
	8086: "数据库", // InfluxDB
	9000: "Web 服务", 9001: "Web 服务", 7001: "Web 服务", 5000: "Web 服务",

	1433: "数据库", 1521: "数据库", 3306: "数据库", 5432: "数据库", 6379: "数据库",
	9042: "数据库", 9200: "数据库", 9300: "数据库", 11211: "数据库", 27017: "数据库",
	27018: "数据库", 5984: "数据库",

	139: "文件共享", 445: "文件共享", 873: "文件共享", 2049: "文件共享", 548: "文件共享",

	25: "邮件服务", 110: "邮件服务", 143: "邮件服务", 465: "邮件服务", 587: "邮件服务",
	993: "邮件服务", 995: "邮件服务",

	53: "基础设施", 67: "基础设施", 68: "基础设施", 69: "基础设施", 88: "基础设施",
	123: "基础设施", 135: "基础设施", 137: "基础设施", 138: "基础设施", 161: "基础设施",
	162: "基础设施", 389: "基础设施", 514: "基础设施", 636: "基础设施", 1812: "基础设施",
	1813: "基础设施", 2379: "基础设施", 2380: "基础设施",

	1883: "消息与调度", 2181: "消息与调度", 5672: "消息与调度", 9092: "消息与调度",
	15672: "消息与调度", 61616: "消息与调度",

	2375: "监控与运维", 2376: "监控与运维", 3000: "监控与运维", 5601: "监控与运维",
	6443: "监控与运维", 9090: "监控与运维", 10250: "监控与运维", 10000: "监控与运维",
}

// serviceCategory 返回端口所属分组与排序权重。
func serviceCategory(port int, service string) (string, int) {
	name := strings.ToLower(strings.TrimSpace(service))
	if category, ok := categoryByService[name]; ok {
		return category, categoryRank[category]
	}
	if category, ok := categoryByPort[port]; ok {
		return category, categoryRank[category]
	}
	return "其他", categoryRank["其他"]
}

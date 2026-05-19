package system

import (
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

// https://github.com/riccoyu/apple-dot-doh/tree/main/profiles
// https://github.com/riccoyu/apple-dot-doh/blob/main/profiles/alidns-doh.mobileconfig
// https://github.com/riccoyu/apple-dot-doh/blob/main/profiles/alidns-dot.mobileconfig

// PlistValue 接口表示所有可能的 Plist 值类型
type PlistValue interface {
	xml.Marshaler
}

// PlistString 字符串类型
type PlistString string

func (s PlistString) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	return e.EncodeElement(string(s), xml.StartElement{Name: xml.Name{Local: "string"}})
}

// PlistInteger 整数类型
type PlistInteger int

func (i PlistInteger) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	return e.EncodeElement(int(i), xml.StartElement{Name: xml.Name{Local: "integer"}})
}

// PlistBoolean 布尔类型
type PlistBoolean bool

func (b PlistBoolean) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	var name string
	if b {
		name = "true"
	} else {
		name = "false"
	}
	// 创建一个开始标签，然后立即结束它
	start = xml.StartElement{Name: xml.Name{Local: name}}
	if err := e.EncodeToken(start); err != nil {
		return err
	}
	return e.EncodeToken(start.End())
}

type PlistStringArray []string

func (a PlistStringArray) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	// 开始数组标签
	if err := e.EncodeToken(xml.StartElement{Name: xml.Name{Local: "array"}}); err != nil {
		return err
	}
	// 编码字典中的每个键值对
	for _, value := range a {
		// 编码值
		if err := e.EncodeElement(PlistString(value), xml.StartElement{Name: xml.Name{Local: "string"}}); err != nil {
			return err
		}
	}
	// 结束数组标签
	return e.EncodeToken(xml.EndElement{Name: xml.Name{Local: "array"}})
}

type PlistArray []PlistDict

func (a PlistArray) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	// 开始数组标签
	if err := e.EncodeToken(xml.StartElement{Name: xml.Name{Local: "array"}}); err != nil {
		return err
	}
	// 遍历数组中的每个字典元素并编码
	for _, dict := range a {
		if err := e.Encode(dict); err != nil {
			return err
		}
	}
	// 结束数组标签
	return e.EncodeToken(xml.EndElement{Name: xml.Name{Local: "array"}})
}

// PlistDict 字典类型（有序）
type PlistDict struct {
	entries []dictEntry
}

type dictEntry struct {
	key   string
	value PlistValue
}

func (d PlistDict) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	// 开始字典标签
	if err := e.EncodeToken(xml.StartElement{Name: xml.Name{Local: "dict"}}); err != nil {
		return err
	}
	// 按添加顺序编码字典中的每个键值对
	for _, entry := range d.entries {
		// 编码键
		if err := e.EncodeElement(entry.key, xml.StartElement{Name: xml.Name{Local: "key"}}); err != nil {
			return err
		}

		// 编码值
		if err := e.Encode(entry.value); err != nil {
			return err
		}
	}
	// 结束字典标签
	return e.EncodeToken(xml.EndElement{Name: xml.Name{Local: "dict"}})
}

// NewPlistValue 创建 Plist 值 (类型安全的方式)
func NewPlistValue(value interface{}) PlistValue {
	switch v := value.(type) {
	case string:
		return PlistString(v)
	case int:
		return PlistInteger(v)
	case bool:
		return PlistBoolean(v)
	case PlistDict:
		return v
	case []string:
		return PlistStringArray(v)
	case []PlistDict: // 多个Dict
		return PlistArray(v)
	default:
		// 对于不支持的类型，尝试转换为字符串
		return PlistString(fmt.Sprintf("%v", v))
	}
}

// NewPlistDict 创建新的 Plist 字典
func NewPlistDict() PlistDict {
	return PlistDict{
		entries: []dictEntry{},
	}
}

// Add 向字典添加键值对（保持顺序）
func (d PlistDict) Add(key string, value interface{}) PlistDict {
	d.entries = append(d.entries, dictEntry{
		key:   key,
		value: NewPlistValue(value),
	})
	return d
}

func (d PlistDict) ToXML() (string, error) {
	// 创建完整的 Plist 结构
	type plist struct {
		XMLName xml.Name  `xml:"plist"`
		Version string    `xml:"version,attr"`
		Dict    PlistDict `xml:"dict"`
	}

	// 创建带版本信息的 Plist
	p := plist{
		Version: "1.0",
		Dict:    d,
	}

	// 生成 XML
	output, err := xml.MarshalIndent(p, "", "  ")
	if err != nil {
		return "", err
	}

	// 添加 XML 头和 DOCTYPE 声明
	const doctype = `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">`
	return xml.Header + doctype + "\n" + string(output), nil
}
func GetIOSConfigDoH(ServerAddresses []string, DoHServerURL string) (string, error) { // 生成IOS配置文件 DoH
	if !strings.HasPrefix(DoHServerURL, "https://") {
		return "", fmt.Errorf("生成IOS-DoH配置文件失败: %s", "必须开启HTTPS服务!")
	}
	mainUUID := uuid.NewSHA1(uuid.NameSpaceDNS, []byte("ghifun-dns-doh-config-Main_PayloadUUID")).String()                    // doh需要修改
	mainPayloadIdentifier := uuid.NewSHA1(uuid.NameSpaceDNS, []byte("ghifun-dns-doh-config-Main_PayloadIdentifier")).String() // dot需要修改
	payloadContentPayloadUUID := uuid.NewSHA1(uuid.NameSpaceDNS, []byte("ghifun-dns-doh-config-PayloadContent_PayloadUUID")).String()
	payloadContentPayloadIdentifier := uuid.NewSHA1(uuid.NameSpaceDNS, []byte("ghifun-dns-doh-config-PayloadContent_PayloadIdentifier")).String()

	ConsentText := NewPlistDict().
		Add("default", "注意：仅iOS 14及以上版本或者macOS 11及以上版本支持DNS DoH的配置")

	DNSSettings := NewPlistDict().
		Add("DNSProtocol", "HTTPS"). // 指定HTTPS
		//Add("ServerAddresses", []string{"2620:fe::fe", "2620:fe::9", "9.9.9.9", "149.112.112.112"}).
		//Add("ServerURL", "https://dns.quad9.net/dns-query")
		Add("ServerAddresses", ServerAddresses).
		Add("ServerURL", DoHServerURL)

	// 创建嵌套的 Plist 字典
	PayloadContent := NewPlistDict().
		Add("DNSSettings", DNSSettings).
		Add("PayloadDescription", "Configures device to use GhifunDNS Encrypted DNS over HTTPS").
		Add("PayloadDisplayName", "GhifunDNS DNS over HTTPS").
		//Add("PayloadIdentifier", "com.apple.dnsSettings.managed."+uuid.New().String()).
		Add("PayloadIdentifier", "com.apple.dnsSettings.managed."+payloadContentPayloadIdentifier).
		Add("PayloadType", "com.apple.dnsSettings.managed").
		//Add("PayloadUUID", uuid.New().String()).
		Add("PayloadUUID", payloadContentPayloadUUID).
		Add("PayloadVersion", 1).
		Add("ProhibitDisablement", false)

	mainDict := NewPlistDict().
		Add("ConsentText", ConsentText).
		Add("PayloadContent", []PlistDict{PayloadContent}).
		Add("PayloadDescription", "配置GhifunDNS的DoH，需要iOS 14+或者macOS 11+").
		Add("PayloadDisplayName", "GhifunDNS Public DoH").
		//Add("PayloadIdentifier", "com.github.riccoyu.apple-doh-alidns"). //com.github.riccoyu.apple-doh-alidns
		Add("PayloadIdentifier", mainPayloadIdentifier). //com.github.riccoyu.apple-doh-alidns
		//Add("PayloadOrganization", "com.github.riccoyu").                //com.github.riccoyu.apple-doh-alidns
		Add("PayloadRemovalDisallowed", false).
		Add("PayloadType", "Configuration").
		//Add("PayloadUUID", strings.ToUpper(uuid.New().String())).
		Add("PayloadUUID", strings.ToUpper(mainUUID)).
		Add("PayloadVersion", 1)

	// 转换为 XML
	xmlOutput, err := mainDict.ToXML()
	if err != nil {
		return "", fmt.Errorf("生成IOS-DoH配置文件失败: %s", err)
	}

	return xmlOutput, nil

}

func GetIOSConfigDoT(ServerAddresses []string, DoTServerName string) (string, error) { // 生成IOS配置文件 DoH
	if DoTServerName == "" {
		return "", fmt.Errorf("生成IOS-DoT配置文件失败: %s", "必须开启DoT服务!")
	}
	mainUUID := uuid.NewSHA1(uuid.NameSpaceDNS, []byte("ghifun-dns-dot-config-Main_PayloadUUID")).String()                    // dot需要修改
	mainPayloadIdentifier := uuid.NewSHA1(uuid.NameSpaceDNS, []byte("ghifun-dns-dot-config-Main_PayloadIdentifier")).String() // dot需要修改
	payloadContentPayloadUUID := uuid.NewSHA1(uuid.NameSpaceDNS, []byte("ghifun-dns-dot-config-PayloadContent_PayloadUUID")).String()
	payloadContentPayloadIdentifier := uuid.NewSHA1(uuid.NameSpaceDNS, []byte("ghifun-dns-dot-config-PayloadContent_PayloadIdentifier")).String()

	ConsentText := NewPlistDict().
		Add("default", "注意：仅iOS 14及以上版本或者macOS 11及以上版本支持DNS DoT的配")

	DNSSettings := NewPlistDict().
		Add("DNSProtocol", "TLS"). // 指定TLS
		//Add("ServerAddresses", []string{"2620:fe::fe", "2620:fe::9", "9.9.9.9", "149.112.112.112"}).
		//Add("ServerURL", "https://dns.quad9.net/dns-query")
		Add("ServerAddresses", ServerAddresses).
		Add("ServerName", DoTServerName) // 与DoH有区别

	// 创建嵌套的 Plist 字典
	PayloadContent := NewPlistDict().
		Add("DNSSettings", DNSSettings).
		Add("PayloadDescription", "Configures device to use GhifunDNS Encrypted DNS over TLS").
		Add("PayloadDisplayName", "GhifunDNS DNS over TLS").
		//Add("PayloadIdentifier", "com.apple.dnsSettings.managed."+uuid.New().String()).
		Add("PayloadIdentifier", "com.apple.dnsSettings.managed."+payloadContentPayloadIdentifier).
		Add("PayloadType", "com.apple.dnsSettings.managed").
		//Add("PayloadUUID", uuid.New().String()).
		Add("PayloadUUID", payloadContentPayloadUUID).
		Add("PayloadVersion", 1).
		Add("ProhibitDisablement", false)

	mainDict := NewPlistDict().
		Add("ConsentText", ConsentText).
		Add("PayloadContent", []PlistDict{PayloadContent}).
		Add("PayloadDescription", "配置GhifunDNS的DoT，需要iOS 14+或者macOS 11+。通常来说，DoT的流量更容易被识别和过滤").
		Add("PayloadDisplayName", "GhifunDNS Public DoT").
		//Add("PayloadIdentifier", "com.github.riccoyu.apple-dot-alidns"). //com.github.riccoyu.apple-doh-alidns
		Add("PayloadIdentifier", mainPayloadIdentifier). //com.github.riccoyu.apple-doh-alidns
		//Add("PayloadOrganization", "com.github.riccoyu").                //com.github.riccoyu.apple-doh-alidns
		Add("PayloadRemovalDisallowed", false).
		Add("PayloadType", "Configuration").
		//Add("PayloadUUID", strings.ToUpper(uuid.New().String())).
		Add("PayloadUUID", strings.ToUpper(mainUUID)).
		Add("PayloadVersion", 1)

	// 转换为 XML
	xmlOutput, err := mainDict.ToXML()
	if err != nil {
		return "", fmt.Errorf("生成IOS-DoT配置文件失败: %s", err)
	}

	return xmlOutput, nil
}

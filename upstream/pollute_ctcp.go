package upstream

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/miekg/dns"
)

// 2025-07-21 这是一种新的DNS去污染方法 TCP链接通过分段发送数据方式被链接重置

const (
	ErrorNone    = 0
	ErrorTimeout = -1
	ErrorUnknown = -2
	//ErrorRCode   = 1
)

// IsPolluteCTCP 完善后的版本
func IsPolluteCTCP(nSendMsg *dns.Msg, nDNSServer string) DNSUpstream {
	var tmpDNSData DNSUpstream
	tmpDNSData.UpstreamServer = nDNSServer

	// 1. 增加拨号超时防止阻塞
	conn, err := net.DialTimeout("tcp", nDNSServer, 2*time.Second)
	if err != nil {
		tmpDNSData.Status = ErrorUnknown
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}
	defer conn.Close()

	// 2. 统一设置截止时间
	conn.SetDeadline(time.Now().Add(3 * time.Second))

	// 3. 传入指针避免结构体大拷贝 (性能优化)
	dnsQuery, err := nSendMsg.Pack()
	if err != nil {
		tmpDNSData.Status = ErrorUnknown
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}

	// 维持原始 sendSize 逻辑: 发送长度 + 1 字节数据，剩下的分段发送
	sendSize := len(dnsQuery) + 1
	if err := sendDNSTCPMessage(conn, dnsQuery, sendSize); err != nil {
		tmpDNSData.Status = ErrorUnknown
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}

	// 4. 接收响应
	response, err := readDNSTCPResponse(conn)
	if err != nil {
		tmpDNSData.Status = ErrorUnknown
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}

	// 5. Unpack 逻辑增加防 Panic 处理
	var tmpMsg dns.Msg
	// 额外检查：如果返回数据过短（小于DNS头部12字节），Unpack 可能会 Panic 或报错
	if len(response) < 12 {
		tmpDNSData.Status = ErrorUnknown
		tmpDNSData.ErrorDescription = fmt.Errorf("invalid dns response length")
		return tmpDNSData
	}

	err = tmpMsg.Unpack(response)
	if err != nil {
		tmpDNSData.Status = ErrorUnknown
		tmpDNSData.ErrorDescription = err
		return tmpDNSData
	}

	tmpDNSData.DnsData = &tmpMsg
	tmpDNSData.Status = ErrorNone
	return tmpDNSData
}

// 完善发送逻辑：主要解决内存分配性能
func sendDNSTCPMessage(conn net.Conn, payload []byte, segmentSize int) error {
	// 性能优化：一次性分配好内存，避免多次 append 产生的内存拷贝
	fullMessage := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(fullMessage[0:2], uint16(len(payload)))
	copy(fullMessage[2:], payload)

	totalSent := 0
	for totalSent < len(fullMessage) {
		end := totalSent + segmentSize
		if end > len(fullMessage) {
			end = len(fullMessage)
		}

		// 性能注意：segment 只是切片引用，不产生新的拷贝
		n, err := conn.Write(fullMessage[totalSent:end])
		if err != nil {
			return err
		}
		totalSent += n
	}
	return nil
}

// 完善读取逻辑：解决潜在的 Panic 与无限循环风险
func readDNSTCPResponse(conn net.Conn) ([]byte, error) {
	lenBuf := make([]byte, 2)
	// 使用 io.ReadFull 替代单次 Read，防止 TCP 分包导致只读到了 1 字节长度
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		return nil, err
	}

	length := binary.BigEndian.Uint16(lenBuf)
	// 性能/安全优化：防止异常巨大的长度前缀导致内存溢出 (DNS TCP 最大 65535)
	if length == 0 || length > 4096 {
		return nil, fmt.Errorf("invalid dns length: %d", length)
	}

	response := make([]byte, length)
	// 使用 io.ReadFull 保证必须读够 length 字节，否则报错，防止 totalRead 逻辑死循环
	if _, err := io.ReadFull(conn, response); err != nil {
		return nil, err
	}

	return response, nil
}

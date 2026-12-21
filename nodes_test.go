package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestBuildAndFormatDirectAndSocksNodes(t *testing.T) {
	primaryIP := "103.45.67.89"

	// 1. 测试 Direct 直连模式 VLESS + Reality
	directNode := BuildNewNode("vless-reality", "::", 20000, "stock.adobe.com", "direct", "", nil, primaryIP)
	if directNode.NodeIP(primaryIP) != primaryIP {
		t.Fatalf("expected direct node IP %s, got %s", primaryIP, directNode.NodeIP(primaryIP))
	}
	directDelivery := directNode.DeliveryLine(primaryIP)
	if !strings.HasPrefix(directDelivery, primaryIP+"----vless://") {
		t.Fatalf("unexpected direct delivery format: %s", directDelivery)
	}
	if !strings.HasSuffix(directDelivery, "#"+primaryIP) {
		t.Fatalf("expected direct link remark #%s, got: %s", primaryIP, directDelivery)
	}

	// 2. 测试 SOCKS5 落地模式 AnyTLS (含自定义 SNI)
	socksEP := &Socks5Endpoint{
		Host:     "8.8.4.4",
		Port:     1080,
		Username: "u123",
		Password: "p456",
	}
	socksOutNode := BuildNewNode("anytls", "::", 20001, "bing.com", "socks", "", socksEP, primaryIP)
	if socksOutNode.NodeIP(primaryIP) != "8.8.4.4" {
		t.Fatalf("expected socks outbound node IP 8.8.4.4, got %s", socksOutNode.NodeIP(primaryIP))
	}
	socksDelivery := socksOutNode.DeliveryLine(primaryIP)
	expectedPrefix := "8.8.4.4:1080:u123:p456----anytls://"
	if !strings.HasPrefix(socksDelivery, expectedPrefix) {
		t.Fatalf("expected prefix %s, got: %s", expectedPrefix, socksDelivery)
	}
	if !strings.HasSuffix(socksDelivery, "#8.8.4.4") {
		t.Fatalf("expected link remark #8.8.4.4, got: %s", socksDelivery)
	}

	// 3. 测试入站 SOCKS5 + 多 IP 绑定 (验证 ipv4_only 防串号策略)
	inboundSocksNode := BuildNewNode("socks", "103.45.67.90", 20002, "", "direct", "103.45.67.90", nil, primaryIP)
	if len(inboundSocksNode.Username) != 8 || len(inboundSocksNode.Password) != 8 {
		t.Fatalf("expected 8-char random username/password, got %q / %q", inboundSocksNode.Username, inboundSocksNode.Password)
	}
	dr, ok := inboundSocksNode.RawOutbound["domain_resolver"].(map[string]any)
	if !ok || dr["strategy"] != "ipv4_only" || dr["server"] != "dns-direct" {
		t.Fatalf("expected multi-IP direct outbound to enforce ipv4_only domain_resolver, got: %+v", inboundSocksNode.RawOutbound)
	}
	listLine := inboundSocksNode.ListViewLine(3, primaryIP)
	if !strings.HasPrefix(listLine, "3---103.45.67.90----103.45.67.90:20002:") {
		t.Fatalf("unexpected list view line: %s", listLine)
	}
}

func TestSaveReloadAndModifySocks5Outbound(t *testing.T) {
	tmpDir := t.TempDir()
	allPath := filepath.Join(tmpDir, "all.json")
	bkDir := filepath.Join(tmpDir, "bk")
	primaryIP := "103.45.67.89"

	ep1 := &Socks5Endpoint{Host: "9.9.9.9", Port: 1080, Username: "olduser", Password: "oldpass"}
	n1 := BuildNewNode("vless-reality", "::", 20000, "stock.adobe.com", "socks", "", ep1, primaryIP)
	origShareLink := n1.ShareLink(primaryIP)

	n2 := BuildNewNode("anytls", "103.45.67.91", 20001, "bing.com", "direct", "103.45.67.91", nil, primaryIP)

	if err := SaveNodesToPath(allPath, bkDir, []ServerNode{n1, n2}); err != nil {
		t.Fatalf("SaveNodesToPath failed: %v", err)
	}

	loaded, err := LoadNodesFromPath(allPath)
	if err != nil || len(loaded) != 2 {
		t.Fatalf("LoadNodesFromPath failed: %v, len=%d", err, len(loaded))
	}

	// 验证从 all.json 重新加载后 Reality 公钥自动由私钥推导一致
	if loaded[0].ShareLink(primaryIP) != origShareLink {
		t.Fatalf("reloaded share link mismatch:\ngot:  %s\nwant: %s", loaded[0].ShareLink(primaryIP), origShareLink)
	}

	// 测试 3. 修改落地：输入新的 SOCKS5 (同 IP 9.9.9.9，但端口/账号/密码改变)
	updates := ParseSocks5Lines([]string{"9.9.9.9:2080:newuser:newpass"})
	allUpdated, changed, unmatched := UpdateSocks5OutboundsByIP(loaded, updates)
	if len(changed) != 1 || len(unmatched) != 0 {
		t.Fatalf("expected 1 changed and 0 unmatched, got changed=%d, unmatched=%d", len(changed), len(unmatched))
	}
	if changed[0].ShareLink(primaryIP) != origShareLink {
		t.Fatalf("inbound share link should remain unchanged after modifying outbound")
	}
	if !strings.HasPrefix(changed[0].DeliveryLine(primaryIP), "9.9.9.9:2080:newuser:newpass----") {
		t.Fatalf("expected updated socks5 prefix in delivery line, got: %s", changed[0].DeliveryLine(primaryIP))
	}

	// 测试 6. 删除节点：按 IP (9.9.9.9) 删除
	rem, del := FilterDeleteNodes(allUpdated, "9.9.9.9", primaryIP)
	if len(del) != 1 || len(rem) != 1 {
		t.Fatalf("FilterDeleteNodes by IP failed: del=%d, rem=%d", len(del), len(rem))
	}
	if rem[0].NodeIP(primaryIP) != "103.45.67.91" {
		t.Fatalf("unexpected remaining node IP: %s", rem[0].NodeIP(primaryIP))
	}
}

func TestSocks5Parser(t *testing.T) {
	input := []string{
		"\ufeff1.1.1.1:1080:user:pass\r",
		"2.2.2.2:1081",
		"socks5://user2:pass2@3.3.3.3:1082",
		"socks://4.4.4.4:1083",
		"  5.5.5.5：1084：u5：p5:with:colons  ",
		"",
		// 单行多个节点（空格与分号分隔）
		"6.6.6.6:1085:u6:p6 7.7.7.7:1086; socks5://u8:p@ss8@8.8.8.8:1087",
		// 住宅代理常见无协议头账密前置 / 后置 / 域名网关格式
		"cust-us:sec@ret@geo.iproyal.com:12321",
		"45.15.98.221:7153@user10:pass10",
		"9.9.9.9|1088|u11|p11",
		"invalid-string",
		"999.999.999.999:1080:u:p",
		"1.2.3.4:invalidport",
	}
	parsed := ParseSocks5Lines(input)
	if len(parsed) != 11 {
		t.Fatalf("expected 11 parsed socks endpoints, got %d: %+v", len(parsed), parsed)
	}
	if parsed[0].Host != "1.1.1.1" || parsed[0].Port != 1080 || parsed[0].Username != "user" || parsed[0].Password != "pass" {
		t.Fatalf("unexpected parsed[0]: %+v", parsed[0])
	}
	if parsed[4].Host != "5.5.5.5" || parsed[4].Port != 1084 || parsed[4].Username != "u5" || parsed[4].Password != "p5:with:colons" {
		t.Fatalf("expected full password with colons preserved in parsed[4], got: %+v", parsed[4])
	}
	if parsed[7].Host != "8.8.8.8" || parsed[7].Port != 1087 || parsed[7].Username != "u8" || parsed[7].Password != "p@ss8" {
		t.Fatalf("expected password with @ preserved in parsed[7], got: %+v", parsed[7])
	}
	if parsed[8].Host != "geo.iproyal.com" || parsed[8].Port != 12321 || parsed[8].Username != "cust-us" || parsed[8].Password != "sec@ret" {
		t.Fatalf("unexpected domain residential proxy parsed[8]: %+v", parsed[8])
	}
	if parsed[9].Host != "45.15.98.221" || parsed[9].Port != 7153 || parsed[9].Username != "user10" || parsed[9].Password != "pass10" {
		t.Fatalf("unexpected host:port@user:pass parsed[9]: %+v", parsed[9])
	}
	if parsed[10].Host != "9.9.9.9" || parsed[10].Port != 1088 || parsed[10].Username != "u11" || parsed[10].Password != "p11" {
		t.Fatalf("unexpected pipe-delimited parsed[10]: %+v", parsed[10])
	}
}

func TestDeleteFilterMultiModes(t *testing.T) {
	primaryIP := "103.45.67.89"
	n1 := BuildNewNode("vless-reality", "::", 20000, "", "direct", "", nil, primaryIP)
	n2 := BuildNewNode("vless-reality", "::", 20001, "", "direct", "", nil, primaryIP)
	n3 := BuildNewNode("vless-reality", "::", 20002, "", "socks", "", &Socks5Endpoint{Host: "8.8.8.8", Port: 1080}, primaryIP)
	n4 := BuildNewNode("vless-reality", "::", 20003, "", "direct", "", nil, primaryIP)
	n5 := BuildNewNode("vless-reality", "::", 20004, "", "direct", "", nil, primaryIP)
	nodes := []ServerNode{n1, n2, n3, n4, n5}

	rem, del := FilterDeleteNodes(nodes, "2", primaryIP)
	if len(del) != 1 || len(rem) != 4 || del[0].ListenPort != 20001 {
		t.Fatalf("delete index 2 failed: del=%d, rem=%d", len(del), len(rem))
	}

	rem, del = FilterDeleteNodes(nodes, "1, 3", primaryIP)
	if len(del) != 2 || len(rem) != 3 {
		t.Fatalf("delete multi indices failed: del=%d, rem=%d", len(del), len(rem))
	}

	rem, del = FilterDeleteNodes(nodes, "2-4", primaryIP)
	if len(del) != 3 || len(rem) != 2 {
		t.Fatalf("delete range 2-4 failed: del=%d, rem=%d", len(del), len(rem))
	}

	rem, del = FilterDeleteNodes(nodes, "8.8.8.8", primaryIP)
	if len(del) != 1 || len(rem) != 4 || del[0].SocksHost != "8.8.8.8" {
		t.Fatalf("delete by socks IP failed: del=%d, rem=%d", len(del), len(rem))
	}

	rem, del = FilterDeleteNodes(nodes, "all", primaryIP)
	if len(del) != 5 || len(rem) != 0 {
		t.Fatalf("delete all failed: del=%d, rem=%d", len(del), len(rem))
	}
}

func TestAllocateFreePortsAndFirewallRanges(t *testing.T) {
	primaryIP := "103.45.67.89"
	if p := NextAvailableStartPort(nil, 5, 35000); p != 35000 {
		t.Fatalf("expected 35000 on empty nodes, got %d", p)
	}

	n1 := BuildNewNode("vless-reality", "::", 35001, "", "direct", "", nil, primaryIP)
	nodes := []ServerNode{n1}

	// 用户手动从 35000 起请求 3 个端口，由于 35001 已被现有节点占用，应自动跳过 35001 分配 [35000, 35002, 35003]
	ports, skipped := AllocateFreePorts(nodes, 35000, 3, "::")
	if !skipped || len(ports) != 3 {
		t.Fatalf("expected skipped=true and 3 ports, got skipped=%v, ports=%v", skipped, ports)
	}
	if ports[0] != 35000 || ports[1] != 35002 || ports[2] != 35003 {
		t.Fatalf("unexpected allocated ports: %v", ports)
	}

	// 验证防火墙仅合并真正连续的端口段，绝不误放行中间高危业务端口
	gotRanges := mergeContiguousPortRanges([]int{50000, 20002, 1080, 20000, 20001, 20001})
	wantRanges := []string{"1080", "20000:20002", "50000"}
	if !reflect.DeepEqual(gotRanges, wantRanges) {
		t.Fatalf("mergeContiguousPortRanges mismatch: got %v, want %v", gotRanges, wantRanges)
	}

	// 验证流式可执行文件比对与复制（低内存安全机制）
	tmpDir := t.TempDir()
	srcBin := filepath.Join(tmpDir, "src.bin")
	dstBin := filepath.Join(tmpDir, "dst.bin")
	payload := []byte(strings.Repeat("chained-proxy-stream-copy-", 4096))
	if err := os.WriteFile(srcBin, payload, 0755); err != nil {
		t.Fatalf("write srcBin failed: %v", err)
	}
	if err := atomicCopyExecutableFromFile(srcBin, dstBin); err != nil {
		t.Fatalf("atomicCopyExecutableFromFile failed: %v", err)
	}
	if !filesIdentical(srcBin, dstBin) {
		t.Fatalf("expected srcBin and dstBin to be identical after stream copy")
	}
}

func TestAllJSONFormatAndValidation(t *testing.T) {
	tmpDir := t.TempDir()
	allPath := filepath.Join(tmpDir, "all.json")
	bkDir := filepath.Join(tmpDir, "bk")
	primaryIP := "1.2.3.4"

	n1 := BuildNewNode("vless-reality", "::", 20000, "stock.adobe.com", "direct", "", nil, primaryIP)
	n2 := BuildNewNode("anytls", "1.2.3.5", 20001, "bing.com", "direct", "1.2.3.5", nil, primaryIP)
	n3 := BuildNewNode("socks", "::", 20002, "", "socks", "", &Socks5Endpoint{Host: "8.8.8.8", Port: 1080, Username: "u", Password: "p"}, primaryIP)

	if err := SaveNodesToPath(allPath, bkDir, []ServerNode{n1, n2, n3}); err != nil {
		t.Fatalf("SaveNodesToPath failed: %v", err)
	}

	data, err := os.ReadFile(allPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}

	logObj, ok := root["log"].(map[string]any)
	if !ok || logObj["level"] != "warn" {
		t.Fatalf("expected log level warn, got: %+v", logObj)
	}

	inbounds, _ := root["inbounds"].([]any)
	outbounds, _ := root["outbounds"].([]any)
	route, _ := root["route"].(map[string]any)
	rules, _ := route["rules"].([]any)

	// 验证 all.json 不含重复 dns 块，且包含 final: direct 与 default_domain_resolver: dns-direct
	if root["dns"] != nil {
		t.Fatalf("all.json should not contain redundant dns block to prevent duplicate DNS server tag conflict")
	}
	if route["default_domain_resolver"] != "dns-direct" || route["final"] != "direct" {
		t.Fatalf("unexpected route header: %+v", route)
	}

	// rules[0] 为 UDP 53 hijack-dns 规则，rules[1..3] 为 3 条节点一一映射规则
	if len(inbounds) != 3 || len(outbounds) != 3 || len(rules) != 4 {
		t.Fatalf("expected 3 inbounds/outbounds and 4 rules (1 hijack-dns + 3 node rules), got %d/%d/%d", len(inbounds), len(outbounds), len(rules))
	}
	firstRule := rules[0].(map[string]any)
	if firstRule["action"] != "hijack-dns" || firstRule["network"] != "udp" {
		t.Fatalf("expected first rule to be UDP hijack-dns, got: %+v", firstRule)
	}

	for i := 0; i < 3; i++ {
		ib := inbounds[i].(map[string]any)
		ob := outbounds[i].(map[string]any)
		rule := rules[i+1].(map[string]any)
		inTag := ib["tag"].(string)
		outTag := ob["tag"].(string)

		if outTag != inTag+"-out" {
			t.Fatalf("outTag %s does not match inTag %s", outTag, inTag)
		}
		inList := rule["inbound"].([]any)
		if len(inList) == 0 || inList[0].(string) != inTag {
			t.Fatalf("rule inbound mismatch: %+v", rule)
		}
		if rule["outbound"].(string) != outTag {
			t.Fatalf("rule outbound mismatch: %+v", rule)
		}
	}

	// 验证再次 LoadNodesFromPath 幂等只加载 3 个真实节点，不会受 hijack-dns 规则影响
	reloaded, err := LoadNodesFromPath(allPath)
	if err != nil || len(reloaded) != 3 {
		t.Fatalf("expected 3 reloaded nodes, got len=%d, err=%v", len(reloaded), err)
	}
}

// startMockSocks5Server 在本地启动一个真实支持 RFC 1929 账密鉴权与 TCP CONNECT 转发的模拟落地 SOCKS5 服务器
func startMockSocks5Server(t *testing.T, expectedUser, expectedPass string) (host string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5 failed: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				if expectedUser != "" {
					_, _ = c.Write([]byte{0x05, 0x02})
					ver := make([]byte, 2)
					if _, err := io.ReadFull(c, ver); err != nil || ver[0] != 0x01 {
						return
					}
					uBuf := make([]byte, int(ver[1]))
					if _, err := io.ReadFull(c, uBuf); err != nil {
						return
					}
					pLen := make([]byte, 1)
					if _, err := io.ReadFull(c, pLen); err != nil {
						return
					}
					pBuf := make([]byte, int(pLen[0]))
					if _, err := io.ReadFull(c, pBuf); err != nil {
						return
					}
					if string(uBuf) != expectedUser || string(pBuf) != expectedPass {
						_, _ = c.Write([]byte{0x01, 0x01})
						return
					}
					_, _ = c.Write([]byte{0x01, 0x00})
				} else {
					_, _ = c.Write([]byte{0x05, 0x00})
				}

				// 若客户端继续发送 CONNECT (0x01)，完成真实转发
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil || req[1] != 0x01 {
					return
				}
				var targetHost string
				switch req[3] {
				case 0x01:
					ipBuf := make([]byte, 4)
					if _, err := io.ReadFull(c, ipBuf); err != nil {
						return
					}
					targetHost = net.IP(ipBuf).String()
				case 0x03:
					dLen := make([]byte, 1)
					if _, err := io.ReadFull(c, dLen); err != nil {
						return
					}
					dBuf := make([]byte, int(dLen[0]))
					if _, err := io.ReadFull(c, dBuf); err != nil {
						return
					}
					targetHost = string(dBuf)
				default:
					return
				}
				portBuf := make([]byte, 2)
				if _, err := io.ReadFull(c, portBuf); err != nil {
					return
				}
				targetPort := int(portBuf[0])<<8 | int(portBuf[1])
				up, err := net.DialTimeout("tcp", net.JoinHostPort(targetHost, fmt.Sprintf("%d", targetPort)), 3*time.Second)
				if err != nil {
					_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
				<-done
			}(conn)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

func TestProbeSocks5RFC1929Live(t *testing.T) {
	host, port := startMockSocks5Server(t, "gooduser", "goodpass")
	items := []Socks5Endpoint{
		{Host: host, Port: port, Username: "gooduser", Password: "goodpass"},
		{Host: host, Port: port, Username: "gooduser", Password: "wrongpass"},
	}
	alive, dead := CheckSocks5List(items)
	if len(alive) != 1 || len(dead) != 1 {
		t.Fatalf("expected 1 alive and 1 dead, got alive=%d, dead=%d", len(alive), len(dead))
	}
}

func TestSaveTimestampedResultFile(t *testing.T) {
	lines := []string{"1.2.3.4----vless://test1", "5.6.7.8----vless://test2"}
	savedPath, err := SaveTimestampedResultFile("测试", lines)
	if err != nil {
		t.Fatalf("SaveTimestampedResultFile failed: %v", err)
	}
	defer os.Remove(savedPath)

	if !strings.Contains(savedPath, "nodes_") {
		t.Fatalf("unexpected savedPath: %s", savedPath)
	}
	data, err := os.ReadFile(savedPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if !strings.Contains(string(data), "1.2.3.4----vless://test1") {
		t.Fatalf("unexpected content: %s", string(data))
	}
}

func TestExportAllNodesToFile(t *testing.T) {
	nodes := []ServerNode{
		{
			InboundType: "vless-reality",
			ListenPort:  20001,
			UUID:        "uuid-1",
			PublicKey:   "pubkey-1",
			ShortID:     "sid-1",
			ServerName:  "stock.adobe.com",
		},
		{
			InboundType: "socks",
			ListenPort:  20002,
			Username:    "u1",
			Password:    "p1",
		},
	}
	savedPath, err := ExportAllNodesToFile(nodes, "1.2.3.4")
	if err != nil {
		t.Fatalf("ExportAllNodesToFile failed: %v", err)
	}
	defer os.Remove(savedPath)

	if !strings.Contains(savedPath, "nodes_") {
		t.Fatalf("unexpected savedPath: %s", savedPath)
	}
	data, err := os.ReadFile(savedPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	str := string(data)
	if !strings.Contains(str, "1.2.3.4----vless://") {
		t.Fatalf("missing vless in content: %s", str)
	}
	if !strings.Contains(str, "1.2.3.4----1.2.3.4:20002:u1:p1") {
		t.Fatalf("missing socks in content: %s", str)
	}
}

func TestRealityKeyDerivation(t *testing.T) {
	for i := 0; i < 100; i++ {
		priv, pub := realityKeyPair()
		derived := realityPublicKeyFromPrivate(priv)
		if pub != derived {
			t.Fatalf("mismatch: pub=%s, derived=%s", pub, derived)
		}
	}
}

func findLocalSingboxBinary() string {
	candidates := []string{
		"./sing-box.exe",
		filepath.Join(os.TempDir(), "sing-box-audit", "sing-box.exe"),
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c
		}
	}
	if p, err := exec.LookPath("sing-box"); err == nil {
		return p
	}
	return ""
}

func TestSingboxLiveMergeAndEndToEndChain(t *testing.T) {
	sbExe := findLocalSingboxBinary()
	if sbExe == "" {
		t.Skip("sing-box binary not found locally, skipping live test")
	}

	// 启动模拟远端目标网站与模拟住宅 SOCKS5 落地服务器
	targetHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("CHAINED_PROXY_OK"))
	}))
	defer targetHTTP.Close()

	landingHost, landingPort := startMockSocks5Server(t, "res_user", "res_pass")

	tmpDir := t.TempDir()
	confDir := filepath.Join(tmpDir, "conf")
	_ = os.MkdirAll(confDir, 0755)
	mainConfigPath := filepath.Join(tmpDir, "config.json")
	allJSONPath := filepath.Join(confDir, "all.json")

	// 1. 生成与 ensureBaseConfigFiles 完全一致的权威主配置 config.json
	mainCfg := map[string]any{
		"log":       map[string]any{"disabled": false, "level": "warn"},
		"dns":       buildOptimalDNSConfig(),
		"inbounds":  []any{},
		"outbounds": []any{map[string]any{"tag": "direct", "type": "direct"}},
		"route": map[string]any{
			"default_domain_resolver": "dns-direct",
			"final":                   "direct",
			"rules":                   []any{},
		},
	}
	mainData, _ := json.MarshalIndent(mainCfg, "", "  ")
	_ = os.WriteFile(mainConfigPath, mainData, 0644)

	// 2. 连续 4 批次混合新增链式 SOCKS5、域名网关 SOCKS5、纯直连、多 IP 绑定节点
	epLive := &Socks5Endpoint{Host: landingHost, Port: landingPort, Username: "res_user", Password: "res_pass"}
	n1 := BuildNewNode("socks", "127.0.0.1", 32001, "", "socks", "", epLive, "127.0.0.1")
	if err := SaveNodesToPath(allJSONPath, "", []ServerNode{n1}); err != nil {
		t.Fatalf("SaveNodesToPath batch 1 failed: %v", err)
	}
	if out, err := exec.Command(sbExe, "check", "-c", mainConfigPath, "-C", confDir).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check batch 1 failed: %v\n%s", err, string(out))
	}

	loaded, _ := LoadNodesFromPath(allJSONPath)
	epDomain := &Socks5Endpoint{Host: "geo.iproyal.com", Port: 12321, Username: "u2", Password: "p2"}
	n2 := BuildNewNode("vless-reality", "127.0.0.1", 32002, "stock.adobe.com", "socks", "", epDomain, "127.0.0.1")
	if err := SaveNodesToPath(allJSONPath, "", append(loaded, n2)); err != nil {
		t.Fatalf("SaveNodesToPath batch 2 failed: %v", err)
	}
	if out, err := exec.Command(sbExe, "check", "-c", mainConfigPath, "-C", confDir).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check batch 2 failed: %v\n%s", err, string(out))
	}

	loaded, _ = LoadNodesFromPath(allJSONPath)
	n3 := BuildNewNode("vless-reality", "127.0.0.1", 32003, "stock.adobe.com", "direct", "", nil, "127.0.0.1")
	n4 := BuildNewNode("socks", "127.0.0.1", 32004, "", "direct", "127.0.0.1", nil, "127.0.0.1")
	if err := SaveNodesToPath(allJSONPath, "", append(loaded, n3, n4)); err != nil {
		t.Fatalf("SaveNodesToPath batch 3 failed: %v", err)
	}
	if out, err := exec.Command(sbExe, "check", "-c", mainConfigPath, "-C", confDir).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check batch 3 failed: %v\n%s", err, string(out))
	}

	// 3. 真实启动 sing-box run 并通过链式节点 (32001 -> Mock Residential SOCKS5 -> targetHTTP) 验证端到端流量转发！
	var runBuf strings.Builder
	runCmd := exec.Command(sbExe, "run", "-c", mainConfigPath, "-C", confDir)
	runCmd.Stdout = &runBuf
	runCmd.Stderr = &runBuf
	if err := runCmd.Start(); err != nil {
		t.Fatalf("sing-box run failed: %v", err)
	}
	defer func() { _ = runCmd.Process.Kill() }()

	for _, port := range []int{32001, 32002, 32003, 32004} {
		var connected bool
		for i := 0; i < 25; i++ {
			time.Sleep(50 * time.Millisecond)
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				connected = true
				break
			}
		}
		if !connected {
			t.Fatalf("port %d not listening; log:\n%s", port, runBuf.String())
		}
	}

	// 使用真实客户端经由 sing-box 链式入站 (127.0.0.1:32001) -> 模拟住宅 SOCKS5 落地 -> 访问目标 HTTP 服务
	body, err := fetchHTTPViaSocks5("127.0.0.1", 32001, n1.Username, n1.Password, targetHTTP.Listener.Addr().String())
	if err != nil {
		t.Fatalf("end-to-end chained proxy HTTP request failed: %v\nsing-box log:\n%s", err, runBuf.String())
	}
	if !strings.Contains(body, "CHAINED_PROXY_OK") {
		t.Fatalf("unexpected chained HTTP response: %s", body)
	}
	t.Logf("End-to-end chained proxy forwarding verified successfully through sing-box 1.14+!")
}

func fetchHTTPViaSocks5(proxyHost string, proxyPort int, user, pass, targetHostPort string) (string, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(proxyHost, fmt.Sprintf("%d", proxyPort)), 3*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		return "", err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[0] != 0x05 || resp[1] != 0x02 {
		return "", fmt.Errorf("unexpected auth method response: %v, err=%v", resp, err)
	}
	auth := append([]byte{0x01, byte(len(user))}, []byte(user)...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, []byte(pass)...)
	if _, err := conn.Write(auth); err != nil {
		return "", err
	}
	authResp := make([]byte, 2)
	if _, err := io.ReadFull(conn, authResp); err != nil || authResp[1] != 0x00 {
		return "", fmt.Errorf("socks5 auth failed: %v, err=%v", authResp, err)
	}

	h, pStr, _ := net.SplitHostPort(targetHostPort)
	var p int
	_, _ = fmt.Sscanf(pStr, "%d", &p)
	ip := net.ParseIP(h).To4()
	req := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], byte(p >> 8), byte(p & 0xff)}
	if _, err := conn.Write(req); err != nil {
		return "", err
	}
	connResp := make([]byte, 10)
	if _, err := io.ReadFull(conn, connResp); err != nil || connResp[1] != 0x00 {
		return "", fmt.Errorf("socks5 connect failed: %v, err=%v", connResp, err)
	}

	httpReq := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetHostPort)
	if _, err := conn.Write([]byte(httpReq)); err != nil {
		return "", err
	}
	raw, err := io.ReadAll(conn)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

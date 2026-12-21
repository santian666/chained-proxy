package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	singboxDir            = "/etc/sing-box"
	singboxConfDir        = "/etc/sing-box/conf"
	singboxBackupDir      = "/etc/sing-box/bk"
	singboxBinDir         = "/etc/sing-box/bin"
	singboxBinPath        = "/etc/sing-box/bin/sing-box"
	singboxMainConfig     = "/etc/sing-box/config.json"
	singboxAllJSON        = "/etc/sing-box/conf/all.json"
	singboxMetaJSON       = "/etc/sing-box/vps_nodes_meta.json"
	envReadyStampPath     = "/etc/sing-box/.chained_proxy_env_v2"
	tlsCertPath           = "/etc/sing-box/bin/tls.cer"
	tlsKeyPath            = "/etc/sing-box/bin/tls.key"
	logDirPath            = "/var/log/sing-box"
	logFilePath           = "/var/log/sing-box/sing-box.log"
	fallbackSingboxStable = "1.14.3"
)

// isEnvironmentAlreadyReady 判断当前服务器基础环境是否已就绪（已就绪时输入 vps 仅做轻量进入菜单，零系统服务扰动、零大内存开销）
func isEnvironmentAlreadyReady() bool {
	requiredFiles := []string{
		envReadyStampPath,
		singboxBinPath,
		singboxMainConfig,
		singboxAllJSON,
		tlsCertPath,
		tlsKeyPath,
		"/etc/systemd/system/sing-box.service",
	}
	for _, p := range requiredFiles {
		info, err := os.Stat(p)
		if err != nil || info.IsDir() || (p != envReadyStampPath && info.Size() == 0) {
			return false
		}
	}
	return true
}

// EnsureEnvironment 首次安装或环境缺失时执行部署；日常输入 vps 打开菜单时走极速零扰动快速通道
func EnsureEnvironment() {
	if runtime.GOOS != "linux" {
		fmt.Println("⚠️  当前非 Linux 环境，仅运行本地演示模式（跳过 systemd/内核部署）。")
		return
	}

	installGlobalShortcut()
	_ = os.MkdirAll(singboxConfDir, 0755)
	_ = os.MkdirAll(singboxBackupDir, 0755)
	_ = os.MkdirAll(singboxBinDir, 0755)
	_ = os.MkdirAll(logDirPath, 0755)

	// 快速通道：环境已部署完成时，输入 vps 直接秒进菜单！不下载大包、不重载内核参数、不重启系统守护进程（彻底杜绝低配机 OOM 或驱动冲突重启）
	if isEnvironmentAlreadyReady() {
		cleanStrayConfFiles()
		CleanLogsAndCacheNow()
		// 若 all.json 意外混入了冗余 dns 块，静默剥离自愈
		healAllJSONRedundantDNS()
		// 仅当 sing-box 未运行时才自动拉起，运行中绝不无故打断现有连接
		if strings.Contains(GetSingboxStatusText(), "stopped") {
			if ValidateSingboxConfig() == nil {
				_ = restartSingboxAndWait()
			}
		}
		return
	}

	fmt.Println("====================================================================")
	fmt.Println("正在执行 Chained Proxy 首次环境初始化与部署保护...")

	// 1. 检查并安装/升级官方正式版 sing-box 内核（采用磁盘流式解压，峰值内存 < 2MB，保护 256M/512M 小内存 VPS 不触发 OOM 重启）
	ensureLatestSingboxBinary()

	// 2. 确保 AnyTLS 所需的自签名证书 (/etc/sing-box/bin/tls.cer & tls.key) 先行就绪
	if err := ensureSelfSignedTLSCert(); err != nil {
		fmt.Printf("⚠️  生成自签名证书警告: %v\n", err)
	}

	// 3. 确保主配置文件 /etc/sing-box/config.json 和 /etc/sing-box/conf/all.json 纯净合规，自动清理冲突碎片
	ensureBaseConfigFiles()

	// 4. 确保 systemd 服务文件存在且锁定 -c 与 -C 参数及高并发句柄限制 LimitNOFILE
	ensureSystemdService()

	// 5. 部署四重日志与缓存自动清理防爆盘机制（绝不重启 systemd-journald 等系统核心守护进程）
	setupLogProtectionAndCleaners()

	// 6. 安全设置当前必要的网络参数（不调用 modprobe 强行加载内核模块，不调用 sysctl --system 全局扫盘，彻底杜绝老旧内核/云厂商定制内核 Panic 重启）
	optimizeKernelNetworkSafe()

	// 7. 校验配置并启动服务
	if err := ValidateSingboxConfig(); err != nil {
		fmt.Printf("⚠️  启动前配置自检提示:\n%v\n", err)
	} else {
		_ = restartSingboxAndWait()
	}

	// 写入初始化完成印记，后续输入 vps 秒进菜单
	_ = os.WriteFile(envReadyStampPath, []byte(time.Now().Format(time.RFC3339)+"\n"), 0644)
	fmt.Println("✅ 环境初始化与防爆盘保护已完成！")
}

func healAllJSONRedundantDNS() {
	data, err := os.ReadFile(singboxAllJSON)
	if err != nil || len(data) == 0 {
		return
	}
	var parsed map[string]any
	if json.Unmarshal(data, &parsed) == nil && parsed["dns"] != nil {
		delete(parsed, "dns")
		_ = writeFormattedJSON(singboxAllJSON, parsed)
	}
}

// filesIdentical 流式比对两个文件大小与内容是否完全一致，不一次性读入大内存
func filesIdentical(pathA, pathB string) bool {
	infoA, errA := os.Stat(pathA)
	infoB, errB := os.Stat(pathB)
	if errA != nil || errB != nil || infoA.IsDir() || infoB.IsDir() {
		return false
	}
	if os.SameFile(infoA, infoB) {
		return true
	}
	if infoA.Size() != infoB.Size() {
		return false
	}
	fA, errA := os.Open(pathA)
	if errA != nil {
		return false
	}
	defer fA.Close()
	fB, errB := os.Open(pathB)
	if errB != nil {
		return false
	}
	defer fB.Close()

	bufA := make([]byte, 32*1024)
	bufB := make([]byte, 32*1024)
	for {
		nA, err1 := fA.Read(bufA)
		nB, err2 := fB.Read(bufB)
		if nA != nB || !bytes.Equal(bufA[:nA], bufB[:nB]) {
			return false
		}
		if err1 == io.EOF && err2 == io.EOF {
			return true
		}
		if err1 != nil || err2 != nil {
			return false
		}
	}
}

// atomicCopyExecutableFromFile 流式原子复制可执行文件（固定 32KB 缓冲，避免一次性在内存驻留数十 MB 二进制触发小鸡 OOM）
func atomicCopyExecutableFromFile(srcPath, targetPath string) error {
	if filesIdentical(srcPath, targetPath) {
		_ = os.Chmod(targetPath, 0755)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
		return err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	tmp := fmt.Sprintf("%s.tmp.%d", targetPath, os.Getpid())
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(dst, src)
	closeErr := dst.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(tmp)
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	}
	if err := os.Rename(tmp, targetPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(targetPath, 0755)
	return nil
}

// installGlobalShortcut 将程序自身原子注册为全球最高优先级的快捷指令，并清理可能与第三方冲突的同名旧脚本
func installGlobalShortcut() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		exe = resolved
	}
	info, err := os.Stat(exe)
	if err != nil || info.Size() == 0 {
		return
	}

	targets := []string{"/usr/local/bin/vps", "/usr/local/bin/chained-proxy"}
	// 若 /usr/bin/vps 或 /bin/vps 已存在（例如云厂商镜像预装了名为 vps 的主机电源/重启控制脚本！），同步替换为本程序防止用户敲 vps 误触宿主机重启脚本
	for _, legacyConflict := range []string{"/usr/bin/vps", "/bin/vps", "/usr/sbin/vps", "/sbin/vps"} {
		if st, err := os.Stat(legacyConflict); err == nil && !st.IsDir() {
			targets = append(targets, legacyConflict)
		}
	}

	updated := false
	for _, target := range targets {
		if exe != target && !filesIdentical(exe, target) {
			if atomicCopyExecutableFromFile(exe, target) == nil {
				updated = true
			}
		}
	}
	if updated {
		fmt.Println("💡 已注册全局快捷指令：今后在任意目录输入 vps 或 chained-proxy 回车即可打开本管理菜单。")
	}
}

func isSingboxInstalled() bool {
	for _, p := range []string{singboxBinPath, "/usr/local/bin/sing-box", "/usr/bin/sing-box"} {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return true
		}
	}
	_, err := exec.LookPath("sing-box")
	return err == nil
}

func resolveSingboxBin() string {
	for _, p := range []string{singboxBinPath, "/usr/local/bin/sing-box", "/usr/bin/sing-box"} {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("sing-box"); err == nil {
		return p
	}
	return singboxBinPath
}

func getSingboxVersionOfBinary(bin string) string {
	if bin == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").CombinedOutput()
	if err != nil {
		return ""
	}
	re := regexp.MustCompile(`sing-box version ([0-9]+\.[0-9]+\.[0-9]+(?:\-[a-zA-Z0-9\.]+)?)`)
	if m := re.FindStringSubmatch(string(out)); len(m) > 1 {
		return strings.TrimSpace(m[1])
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) > 0 {
		return strings.TrimSpace(lines[0])
	}
	return ""
}

func getLocalSingboxVersion() string {
	return getSingboxVersionOfBinary(resolveSingboxBin())
}

type githubRelease struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func resolveSingboxArch() string {
	switch runtime.GOARCH {
	case "arm64":
		return "arm64"
	case "arm":
		return "armv7"
	case "386":
		return "386"
	default:
		return "amd64"
	}
}

// fetchLatestSingboxRelease 优先通过 GitHub API 获取最新版本；若触发共享 IP 403 限流则自动走 Web 302 重定向无配额解析
func fetchLatestSingboxRelease(arch string) (latestVer string, downloadURL string) {
	expectedSuffix := fmt.Sprintf("linux-%s.tar.gz", arch)
	client := &http.Client{Timeout: 12 * time.Second}

	if req, err := http.NewRequest("GET", "https://api.github.com/repos/SagerNet/sing-box/releases/latest", nil); err == nil {
		req.Header.Set("User-Agent", "chained-proxy-server/1.0")
		if resp, err := client.Do(req); err == nil {
			if resp.StatusCode == http.StatusOK {
				var release githubRelease
				if json.NewDecoder(resp.Body).Decode(&release) == nil && release.TagName != "" {
					latestVer = strings.TrimPrefix(strings.TrimSpace(release.TagName), "v")
					for _, asset := range release.Assets {
						if strings.HasSuffix(asset.Name, expectedSuffix) && !strings.Contains(asset.Name, "musl") {
							downloadURL = asset.BrowserDownloadURL
							break
						}
					}
				}
			}
			_ = resp.Body.Close()
		}
	}

	// Fallback: 通过 github.com/releases/latest 的 302 Location 获取版本号（不受 GitHub API 60次/小时限流影响）
	if latestVer == "" {
		noRedirectClient := &http.Client{
			Timeout: 12 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		if req, err := http.NewRequest("HEAD", "https://github.com/SagerNet/sing-box/releases/latest", nil); err == nil {
			req.Header.Set("User-Agent", "chained-proxy-server/1.0")
			if resp, err := noRedirectClient.Do(req); err == nil {
				loc := resp.Header.Get("Location")
				_ = resp.Body.Close()
				if idx := strings.LastIndex(loc, "/tag/"); idx != -1 {
					tag := strings.TrimSpace(loc[idx+len("/tag/"):])
					tag = strings.TrimPrefix(strings.Split(tag, "?")[0], "v")
					if tag != "" && !strings.Contains(tag, "/") {
						latestVer = tag
					}
				}
			}
		}
	}

	if latestVer != "" && downloadURL == "" {
		downloadURL = fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/sing-box-%s-linux-%s.tar.gz", latestVer, latestVer, arch)
	}
	return latestVer, downloadURL
}

func ensureLatestSingboxBinary() {
	localVer := getLocalSingboxVersion()
	cleanLocal := strings.TrimPrefix(strings.TrimSpace(localVer), "v")
	arch := resolveSingboxArch()

	latestVer, downloadURL := fetchLatestSingboxRelease(arch)
	if latestVer == "" {
		if cleanLocal != "" {
			syncSingboxBinaryPaths()
			fmt.Printf("-> 当前本机 sing-box 版本: v%s (远端版本检查跳过)\n", cleanLocal)
			return
		}
		latestVer = fallbackSingboxStable
		downloadURL = fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/sing-box-%s-linux-%s.tar.gz", latestVer, latestVer, arch)
	}

	if cleanLocal != "" && cleanLocal == latestVer {
		syncSingboxBinaryPaths()
		fmt.Printf("-> 当前 sing-box 内核已是官方最新版: v%s\n", latestVer)
		return
	}

	fmt.Printf("-> 正在升级/安装官方最新版 sing-box 内核 (v%s -> v%s)...\n", emptyFallback(cleanLocal, "未安装"), latestVer)
	if err := downloadAndInstallSingboxTarGz(downloadURL); err != nil {
		fmt.Printf("⚠️  自动下载最新版 sing-box 失败: %v\n", err)
		return
	}
	fmt.Printf("✅ 已成功部署 sing-box 内核: v%s\n", getLocalSingboxVersion())
}

// syncSingboxBinaryPaths 流式同步多路径 sing-box 二进制，消除手动 apt/脚本导致双内核冲突
func syncSingboxBinaryPaths() {
	primary := resolveSingboxBin()
	if info, err := os.Stat(primary); err != nil || info.Size() == 0 {
		return
	}
	targets := []string{singboxBinPath, "/usr/local/bin/sing-box"}
	if _, err := os.Stat("/usr/bin/sing-box"); err == nil {
		targets = append(targets, "/usr/bin/sing-box")
	}
	for _, t := range targets {
		if t != primary {
			_ = atomicCopyExecutableFromFile(primary, t)
		}
	}
}

// downloadAndInstallSingboxTarGz 全程磁盘流式解压与校验（峰值 RAM 占用 < 2MB，彻底保护 128M/256M/512M 超小内存 VPS 不触发 Linux OOM panic 重启）
func downloadAndInstallSingboxTarGz(url string) error {
	client := &http.Client{Timeout: 180 * time.Second}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "chained-proxy-server/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP 状态码 %d", resp.StatusCode)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	defer gz.Close()

	_ = os.MkdirAll(singboxBinDir, 0755)
	verifyTmp := fmt.Sprintf("%s.verify.%d", singboxBinPath, os.Getpid())
	defer func() { _ = os.Remove(verifyTmp) }()

	tr := tar.NewReader(gz)
	found := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg && filepath.Base(hdr.Name) == "sing-box" {
			outFile, openErr := os.OpenFile(verifyTmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
			if openErr != nil {
				return openErr
			}
			written, copyErr := io.Copy(outFile, tr)
			closeErr := outFile.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if written > 0 {
				found = true
			}
			break
		}
	}
	if !found {
		return fmt.Errorf("压缩包中未找到 sing-box 可执行文件")
	}

	// 验证下载的二进制可执行且架构匹配
	ver := getSingboxVersionOfBinary(verifyTmp)
	if ver == "" {
		return fmt.Errorf("下载的 sing-box 二进制校验未通过（架构不匹配或文件损坏）")
	}

	targets := []string{singboxBinPath, "/usr/local/bin/sing-box"}
	if _, err := os.Stat("/usr/bin/sing-box"); err == nil {
		targets = append(targets, "/usr/bin/sing-box")
	}
	for _, target := range targets {
		if err := atomicCopyExecutableFromFile(verifyTmp, target); err != nil && target == singboxBinPath {
			return err
		}
	}
	return nil
}

// probeDNSUDP 发送最小标准 DNS 查询包检测指定公共 UDP DNS 在当前机房是否畅通（防部分云机房封锁特定 UDP 53）
func probeDNSUDP(serverIP string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(serverIP, "53"), timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	query := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	if _, err := conn.Write(query); err != nil {
		return false
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	return err == nil && n >= 12 && buf[0] == 0x12 && buf[1] == 0x34
}

// buildOptimalDNSConfig 构建 sing-box 1.14+ 权威全局 DNS 配置，自动优选当前机房最快的可用 DNS 作为 dns-direct
func buildOptimalDNSConfig() map[string]any {
	primaryUDP := "8.8.8.8"
	backupUDP := "1.1.1.1"
	primaryType := "udp"

	if runtime.GOOS == "linux" {
		if probeDNSUDP("8.8.8.8", 600*time.Millisecond) {
			primaryUDP = "8.8.8.8"
			backupUDP = "1.1.1.1"
		} else if probeDNSUDP("1.1.1.1", 600*time.Millisecond) {
			primaryUDP = "1.1.1.1"
			backupUDP = "8.8.8.8"
		} else if probeDNSUDP("9.9.9.9", 600*time.Millisecond) {
			primaryUDP = "9.9.9.9"
			backupUDP = "1.1.1.1"
		} else {
			primaryType = "tcp"
			primaryUDP = "1.1.1.1"
		}
	}

	return map[string]any{
		"servers": []any{
			map[string]any{
				"tag":    "dns-direct",
				"type":   primaryType,
				"server": primaryUDP,
			},
			map[string]any{
				"tag":    "dns-backup",
				"type":   "udp",
				"server": backupUDP,
			},
			map[string]any{
				"tag":    "dns-tcp",
				"type":   "tcp",
				"server": "8.8.8.8",
			},
			map[string]any{
				"tag":  "dns-local",
				"type": "local",
			},
		},
		"final": "dns-direct",
	}
}

// cleanStrayConfFiles 清理 /etc/sing-box/conf 下除 all.json 外的第三方残留 .json 文件（先移入备份目录再移除，彻底避免重名 tag/端口冲突）
func cleanStrayConfFiles() {
	entries, err := os.ReadDir(singboxConfDir)
	if err != nil {
		return
	}
	_ = os.MkdirAll(singboxBackupDir, 0755)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") || e.Name() == "all.json" {
			continue
		}
		full := filepath.Join(singboxConfDir, e.Name())
		if data, err := os.ReadFile(full); err == nil && len(data) > 0 {
			bkName := fmt.Sprintf("stray_%s_%s", time.Now().Format("20060102_150405"), e.Name())
			_ = os.WriteFile(filepath.Join(singboxBackupDir, bkName), data, 0644)
		}
		_ = os.Remove(full)
	}
}

func ensureBaseConfigFiles() {
	_ = os.MkdirAll(singboxConfDir, 0755)
	_ = os.MkdirAll(singboxBackupDir, 0755)
	_ = os.MkdirAll(logDirPath, 0755)

	cleanStrayConfFiles()

	dnsBlock := buildOptimalDNSConfig()
	mainCfg := map[string]any{
		"log": map[string]any{
			"disabled":  false,
			"level":     "warn",
			"output":    logFilePath,
			"timestamp": true,
		},
		"dns":       dnsBlock,
		"inbounds":  []any{},
		"outbounds": []any{map[string]any{"tag": "direct", "type": "direct"}},
		"route": map[string]any{
			"default_domain_resolver": "dns-direct",
			"final":                   "direct",
			"rules":                   []any{},
		},
	}
	_ = writeFormattedJSON(singboxMainConfig, mainCfg)

	if _, err := os.Stat(singboxAllJSON); os.IsNotExist(err) {
		initialAll := map[string]any{
			"log": map[string]any{
				"disabled":  false,
				"level":     "warn",
				"output":    logFilePath,
				"timestamp": true,
			},
			"inbounds":  []any{},
			"outbounds": []any{},
			"route": map[string]any{
				"default_domain_resolver": "dns-direct",
				"final":                   "direct",
				"rules": []any{
					buildUDPDNSHijackRule(),
				},
			},
		}
		_ = writeFormattedJSON(singboxAllJSON, initialAll)
	} else {
		if existingNodes, err := LoadCurrentNodes(); err == nil {
			_ = SaveNodesToPath(singboxAllJSON, "", existingNodes)
		} else {
			healAllJSONRedundantDNS()
		}
	}
}

func ensureSystemdService() {
	servicePath := "/etc/systemd/system/sing-box.service"
	bin := singboxBinPath
	if _, err := os.Stat(bin); err != nil {
		bin = resolveSingboxBin()
	}

	unit := fmt.Sprintf(`[Unit]
Description=sing-box service (Chained Proxy)
Documentation=https://sing-box.sagernet.org
After=network.target nss-lookup.target network-online.target
Wants=network-online.target

[Service]
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_SYS_PTRACE CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_SYS_PTRACE CAP_DAC_READ_SEARCH
ExecStart=%s run -c %s -C %s
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`, bin, singboxMainConfig, singboxConfDir)
	_ = os.WriteFile(servicePath, []byte(unit), 0644)

	dropInDir := "/etc/systemd/system/sing-box.service.d"
	_ = os.MkdirAll(dropInDir, 0755)
	dropIn := fmt.Sprintf(`[Service]
LogsDirectory=sing-box
ExecStart=
ExecStart=%s run -c %s -C %s
LimitNOFILE=1048576
StandardOutput=append:/var/log/sing-box/service.log
StandardError=append:/var/log/sing-box/service.log
`, bin, singboxMainConfig, singboxConfDir)
	_ = os.WriteFile(filepath.Join(dropInDir, "90-vps-management-log.conf"), []byte(dropIn), 0644)
	runBashCommand("systemctl daemon-reload >/dev/null 2>&1 || true; systemctl enable sing-box >/dev/null 2>&1 || true", 15*time.Second)
}

// ensureSelfSignedTLSCert 生成 10 年期自签名证书供 AnyTLS 协议使用
func ensureSelfSignedTLSCert() error {
	if info1, err1 := os.Stat(tlsCertPath); err1 == nil && info1.Size() > 0 {
		if info2, err2 := os.Stat(tlsKeyPath); err2 == nil && info2.Size() > 0 {
			return nil
		}
	}
	_ = os.MkdirAll(filepath.Dir(tlsCertPath), 0755)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "bing.com",
			Organization: []string{"Microsoft Corporation"},
		},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"bing.com", "*.bing.com"},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	certOut, err := os.OpenFile(tlsCertPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	defer certOut.Close()
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}); err != nil {
		return err
	}
	privBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	keyOut, err := os.OpenFile(tlsKeyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer keyOut.Close()
	return pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes})
}

// setupLogProtectionAndCleaners 部署 4 重日志与缓存自动清理机制（严禁重启 systemd-journald，避免引发 LXC/容器/特定云镜像 dbus/sshd 级联故障或硬件看门狗重启）
func setupLogProtectionAndCleaners() {
	// 1. Journald 50M 限额配置文件（搭配 journalctl --vacuum-size 生效，绝不 restart systemd-journald）
	_ = os.MkdirAll("/etc/systemd/journald.conf.d", 0755)
	journalConf := `[Journal]
SystemMaxUse=50M
RuntimeMaxUse=30M
MaxRetentionSec=3day
`
	_ = os.WriteFile("/etc/systemd/journald.conf.d/90-singbox-limit.conf", []byte(journalConf), 0644)

	// 2. Logrotate 配置
	_ = os.MkdirAll("/etc/logrotate.d", 0755)
	logrotateConf := `/var/log/sing-box.log /var/log/sing-box/*.log {
  daily
  maxsize 10M
  rotate 3
  compress
  dateext
  dateformat -%Y%m%d%H%M%S
  missingok
  notifempty
  copytruncate
}
`
	_ = os.WriteFile("/etc/logrotate.d/vps-management-singbox", []byte(logrotateConf), 0644)

	// 3. 定时清理脚本 (/usr/local/sbin/vps-management-singbox-log-clean)
	_ = os.MkdirAll("/usr/local/sbin", 0755)
	cleanScript := `#!/bin/sh
set -eu
max_bytes=10485760
for log_file in /var/log/sing-box.log /var/log/sing-box/*.log; do
  [ -f "$log_file" ] || continue
  log_size=$(wc -c < "$log_file" 2>/dev/null || echo 0)
  if [ "$log_size" -gt "$max_bytes" ]; then
    : > "$log_file"
  fi
done
find /var/log/sing-box -maxdepth 1 -type f -name '*.log.*' -mtime +3 -delete 2>/dev/null || true
find /var/log -maxdepth 1 -type f -name 'sing-box.log.*' -mtime +3 -delete 2>/dev/null || true
rm -rf /tmp/sb_node_ip /tmp/vps-mgmt-* /tmp/vps-management-* 2>/dev/null || true
if command -v journalctl >/dev/null 2>&1; then
  journalctl --vacuum-size=50M >/dev/null 2>&1 || true
fi
`
	_ = os.WriteFile("/usr/local/sbin/vps-management-singbox-log-clean", []byte(cleanScript), 0755)

	// 4. Systemd Timer (每 2 小时自动执行一次) + Cron 兜底
	serviceUnit := `[Unit]
Description=清理并截断 sing-box 日志与缓存

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/vps-management-singbox-log-clean
StandardOutput=null
StandardError=null
`
	timerUnit := `[Unit]
Description=每 2 小时自动清理 sing-box 日志与缓存防爆盘

[Timer]
OnBootSec=5min
OnUnitActiveSec=2h
Persistent=true
Unit=vps-management-singbox-log-clean.service

[Install]
WantedBy=timers.target
`
	_ = os.WriteFile("/etc/systemd/system/vps-management-singbox-log-clean.service", []byte(serviceUnit), 0644)
	_ = os.WriteFile("/etc/systemd/system/vps-management-singbox-log-clean.timer", []byte(timerUnit), 0644)
	_ = os.MkdirAll("/etc/cron.d", 0755)
	_ = os.WriteFile("/etc/cron.d/vps-management-singbox-clean", []byte("0 */2 * * * root /usr/local/sbin/vps-management-singbox-log-clean >/dev/null 2>&1\n"), 0644)

	runBashCommand(`
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl enable --now vps-management-singbox-log-clean.timer >/dev/null 2>&1 || true
/usr/local/sbin/vps-management-singbox-log-clean >/dev/null 2>&1 || true
`, 15*time.Second)

	CleanLogsAndCacheNow()
}

// CleanLogsAndCacheNow 立即清理超限日志与临时缓存（在每次菜单操作及重启前自动调用）
func CleanLogsAndCacheNow() {
	if runtime.GOOS != "linux" {
		return
	}
	const maxLogBytes = 10 * 1024 * 1024 // 10MB
	files, _ := filepath.Glob("/var/log/sing-box/*.log")
	files = append(files, "/var/log/sing-box.log")
	for _, f := range files {
		if info, err := os.Stat(f); err == nil && info.Size() > maxLogBytes {
			_ = os.Truncate(f, 0)
		}
	}
	// 清理历史备份过多文件（保留最近 30 份备份，防止 bk 目录膨胀）
	if entries, err := os.ReadDir(singboxBackupDir); err == nil && len(entries) > 30 {
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})
		for i := 0; i < len(entries)-30; i++ {
			_ = os.Remove(filepath.Join(singboxBackupDir, entries[i].Name()))
		}
	}
}

// optimizeKernelNetworkSafe 安全设置网络参数：
// 1. 严禁调用 `modprobe tcp_bbr`（部分定制/老旧云内核或 OpenVZ/LXC 动态加载模块会直接触发 Kernel Panic 导致机器硬重启！）
// 2. 严禁调用 `sysctl --system`（会重新加载宿主机 /etc/sysctl.conf 等第三方文件，若系统原有配置含 panic/reboot/错误路由参数会直接导致死机断网！）
// 3. 仅在内核原生已包含 bbr 时启用，且仅使用 `sysctl -p <专属文件>` 应用本程序所需的最小安全子集。
func optimizeKernelNetworkSafe() {
	if runtime.GOOS != "linux" {
		return
	}
	var lines []string
	lines = append(lines,
		"net.ipv4.conf.all.rp_filter = 0",
		"net.ipv4.conf.default.rp_filter = 0",
		"net.ipv4.ip_nonlocal_bind = 1",
		"fs.file-max = 1048576",
	)

	// 仅当 /proc/sys/net/ipv4/tcp_available_congestion_control 中已原生支持 bbr 时才写入 bbr，绝不强行 modprobe 内核模块
	if avail, err := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control"); err == nil {
		for _, field := range strings.Fields(string(avail)) {
			if field == "bbr" {
				lines = append(lines,
					"net.core.default_qdisc = fq",
					"net.ipv4.tcp_congestion_control = bbr",
				)
				break
			}
		}
	}

	confPath := "/etc/sysctl.d/99-vps-singbox.conf"
	_ = os.MkdirAll("/etc/sysctl.d", 0755)
	_ = os.WriteFile(confPath, []byte(strings.Join(lines, "\n")+"\n"), 0644)
	// 仅定向应用单个文件，绝不执行 sysctl --system 全局扫盘
	runBashCommand("sysctl -e -q -p /etc/sysctl.d/99-vps-singbox.conf >/dev/null 2>&1 || true", 5*time.Second)
}

// mergeContiguousPortRanges 将端口列表去重排序后仅合并真正连续的端口段，防止跨段误放行中间高危端口
func mergeContiguousPortRanges(ports []int) []string {
	seen := map[int]bool{}
	var valid []int
	for _, p := range ports {
		if p > 0 && p <= 65535 && !seen[p] {
			seen[p] = true
			valid = append(valid, p)
		}
	}
	if len(valid) == 0 {
		return nil
	}
	sort.Ints(valid)

	var ranges []string
	start, end := valid[0], valid[0]
	for i := 1; i < len(valid); i++ {
		if valid[i] == end+1 {
			end = valid[i]
		} else {
			if end > start {
				ranges = append(ranges, fmt.Sprintf("%d:%d", start, end))
			} else {
				ranges = append(ranges, strconv.Itoa(start))
			}
			start, end = valid[i], valid[i]
		}
	}
	if end > start {
		ranges = append(ranges, fmt.Sprintf("%d:%d", start, end))
	} else {
		ranges = append(ranges, strconv.Itoa(start))
	}
	return ranges
}

// AllowFirewallPorts 自动在防火墙精准放行节点实际监听的端口/连续端口段
func AllowFirewallPorts(ports []int) {
	if runtime.GOOS != "linux" || len(ports) == 0 {
		return
	}
	ranges := mergeContiguousPortRanges(ports)
	if len(ranges) == 0 {
		return
	}

	var sb strings.Builder
	sb.WriteString("if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q \"Status: active\"; then\n")
	for _, r := range ranges {
		sb.WriteString(fmt.Sprintf("  ufw allow %s/tcp >/dev/null 2>&1 || true\n", r))
		sb.WriteString(fmt.Sprintf("  ufw allow %s/udp >/dev/null 2>&1 || true\n", r))
	}
	sb.WriteString("fi\n")

	sb.WriteString("if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then\n")
	for _, r := range ranges {
		fwRange := strings.ReplaceAll(r, ":", "-")
		sb.WriteString(fmt.Sprintf("  firewall-cmd --add-port=%s/tcp --permanent >/dev/null 2>&1 || true\n", fwRange))
		sb.WriteString(fmt.Sprintf("  firewall-cmd --add-port=%s/udp --permanent >/dev/null 2>&1 || true\n", fwRange))
	}
	sb.WriteString("  firewall-cmd --reload >/dev/null 2>&1 || true\n")
	sb.WriteString("fi\n")

	runBashCommand(sb.String(), 20*time.Second)
}

// ValidateSingboxConfig 调用 sing-box check 检验配置合法性
func ValidateSingboxConfig() error {
	if runtime.GOOS != "linux" {
		return nil
	}
	bin := resolveSingboxBin()
	if _, err := os.Stat(bin); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "check", "-c", singboxMainConfig, "-C", singboxConfDir).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}

// SaveAndApplyNodes 事务性保存节点配置、校验合法性并重启生效；若校验异常自动回滚至变更前状态，绝不损坏正在运行的服务
func SaveAndApplyNodes(nodes []ServerNode, reason string) error {
	prevData, hadPrev := readExistingFile(singboxAllJSON)

	if err := SaveNodesToAllJSON(nodes); err != nil {
		return fmt.Errorf("写入配置失败: %w", err)
	}

	if runtime.GOOS == "linux" {
		cleanStrayConfFiles()
		if err := ValidateSingboxConfig(); err != nil {
			if hadPrev {
				_ = os.WriteFile(singboxAllJSON, prevData, 0644)
			}
			return fmt.Errorf("sing-box 配置校验未通过（已自动回滚至修改前的正常配置）:\n%v", err)
		}
	}

	ApplyAndRestartSingbox(reason)
	return nil
}

func readExistingFile(path string) ([]byte, bool) {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return nil, false
	}
	return data, true
}

// ApplyAndRestartSingbox 无论执行哪个菜单功能，最后统一清理缓存、校验配置并重启 sing-box 生效
func ApplyAndRestartSingbox(reason string) {
	fmt.Println("--------------------------------------------------------------------")
	CleanLogsAndCacheNow()

	if runtime.GOOS != "linux" {
		fmt.Printf("🔄 [%s] 本地模式：已模拟清理日志缓存并重启 sing-box 生效。\n", reason)
		fmt.Println("--------------------------------------------------------------------")
		return
	}

	cleanStrayConfFiles()

	if err := ValidateSingboxConfig(); err != nil {
		fmt.Printf("❌ [配置校验失败] sing-box check 报错:\n%v\n", err)
		fmt.Println("--------------------------------------------------------------------")
		return
	}

	if nodes, err := LoadCurrentNodes(); err == nil && len(nodes) > 0 {
		var ports []int
		for _, n := range nodes {
			if n.ListenPort > 0 {
				ports = append(ports, n.ListenPort)
			}
		}
		AllowFirewallPorts(ports)
	}

	_ = restartSingboxAndWait()
	status := GetSingboxStatusText()
	fmt.Printf("✅ [%s] 已自动清理日志缓存并重启 sing-box 生效！(当前状态: %s)\n", reason, status)
	if strings.Contains(status, "stopped") {
		if diag := readRecentSingboxError(); diag != "" {
			fmt.Printf("⚠️  服务启动异常诊断:\n%s\n", diag)
		}
	}
	fmt.Println("--------------------------------------------------------------------")
}

func restartSingboxAndWait() error {
	cmd := `
if command -v systemctl >/dev/null 2>&1; then
  systemctl restart sing-box >/dev/null 2>&1 && exit 0
fi
for p in /usr/local/bin/sb /usr/bin/sb /bin/sb /etc/sing-box/sb; do
  if [ -x "$p" ]; then "$p" restart >/dev/null 2>&1 && exit 0; fi
done
if command -v service >/dev/null 2>&1; then
  service sing-box restart >/dev/null 2>&1 && exit 0
fi
`
	runBashCommand(cmd, 30*time.Second)
	time.Sleep(350 * time.Millisecond)
	return nil
}

func readRecentSingboxError() string {
	for _, p := range []string{"/var/log/sing-box/service.log", logFilePath} {
		data, err := os.ReadFile(p)
		if err != nil || len(data) == 0 {
			continue
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		start := len(lines) - 5
		if start < 0 {
			start = 0
		}
		snippet := strings.TrimSpace(strings.Join(lines[start:], "\n"))
		if snippet != "" {
			return snippet
		}
	}
	return ""
}

func GetSingboxStatusText() string {
	if runtime.GOOS != "linux" {
		return "演示运行中 (active)"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "systemctl", "is-active", "sing-box").CombinedOutput(); err == nil {
		s := strings.TrimSpace(string(out))
		if s == "active" {
			return "运行中 (active)"
		}
	}
	if out, err := exec.CommandContext(ctx, "pgrep", "-x", "sing-box").CombinedOutput(); err == nil && len(bytes.TrimSpace(out)) > 0 {
		return "运行中 (pid:" + strings.ReplaceAll(strings.TrimSpace(string(out)), "\n", ",") + ")"
	}
	return "未运行 (stopped)"
}

// DetectLocalPublicIPs 探测本机所有公网 IPv4 地址（主 IP 排在第一位）
func DetectLocalPublicIPs() (string, []string) {
	seen := map[string]bool{}
	var ips []string
	addIP := func(raw string) {
		raw = strings.TrimSpace(raw)
		parsed := net.ParseIP(raw)
		if parsed == nil || parsed.To4() == nil || parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() || parsed.IsUnspecified() {
			return
		}
		ipStr := parsed.String()
		if !seen[ipStr] {
			seen[ipStr] = true
			ips = append(ips, ipStr)
		}
	}

	// 1. 优先枚举本机所有网卡上的全球范围公网 IPv4（纯本地毫秒级完成，零网络等待）
	var ifaceIPs []string
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() {
				ifaceIPs = append(ifaceIPs, ip.String())
			}
		}
		sort.Strings(ifaceIPs)
	}

	// 2. 探测默认外部出口主 IP（确保多网卡机器或 NAT 机器主 IP 排第一；若本机单公网网卡已明确则无需阻塞）
	if len(ifaceIPs) != 1 {
		for _, url := range []string{"https://api.ipify.org", "https://ipinfo.io/ip", "https://icanhazip.com"} {
			client := &http.Client{Timeout: 2 * time.Second}
			if resp, err := client.Get(url); err == nil {
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				addIP(string(b))
				if len(ips) > 0 {
					break
				}
			}
		}
	}

	for _, ip := range ifaceIPs {
		addIP(ip)
	}

	primary := "127.0.0.1"
	if len(ips) > 0 {
		primary = ips[0]
	}
	return primary, ips
}

func runBashCommand(script string, timeout time.Duration) string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-c", script)
	out, _ := cmd.CombinedOutput()
	return string(out)
}

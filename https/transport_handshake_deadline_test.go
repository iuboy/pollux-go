package https

// 第四轮安全审计（批 D）Fix 6 回归测试：NewTLCPTransport 的 DialTLSContext
// 在 ctx 未携带 deadline 时补 defaultTLSHandshakeTimeout（10s）握手时长
// 上界——此前直用无上界 ctx，僵死服务器可无限拖延握手；已有 deadline 不
// 覆盖。

import (
	"context"
	"errors"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/iuboy/pollux-go/tlcp"
)

// blackHoleListener 返回一个只接受连接、不回任何字节的监听器：客户端
// ClientHello 发出后握手读取将一直阻塞，直到 deadline（或其缺失）生效。
//
// 已接受的连接由各自的 goroutine 持有到用例结束，Cleanup 先关监听器、等
// accept 循环退出，再由这些 goroutine 关闭连接。引用不能丢：net.Conn 的 netFD
// 带 finalizer，一旦不可达，下一次 GC 就关闭 fd，客户端随即读到
// connection reset，握手在 deadline 之前失败——何时撞上 GC 不定，全量运行时
// 偶发。
func blackHoleListener(t *testing.T) net.Addr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	t.Cleanup(func() {
		_ = ln.Close()
		<-stopped
	})
	go func() {
		defer close(stopped)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// 不读、不回，持有 conn 直到 accept 循环退出。
			go func() {
				<-stopped
				_ = conn.Close()
			}()
			// accept 后强制一次 GC：conn 若不可达，这一轮的 finalizer 就会关掉
			// 它的 fd。把「引用被丢」的回归固定成必现，不再靠全量运行碰运气。
			runtime.GC()
		}
	}()
	return ln.Addr()
}

// TestNewTLCPTransport_DefaultHandshakeDeadline 锁定 Fix 6 主路径：ctx 无
// deadline 时，黑洞服务器上的握手在默认 10s 上界附近失败——修复前该调用
// 会无限期挂起（本用例因此标注长耗时，短模式跳过）。
func TestNewTLCPTransport_DefaultHandshakeDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("默认握手超时需等待 ~10s，短模式跳过")
	}
	addr := blackHoleListener(t)
	tr, err := NewTLCPTransport(&tlcp.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	conn, err := tr.DialTLSContext(context.Background(), "tcp", addr.String())
	elapsed := time.Since(start)
	if err == nil {
		_ = conn.Close()
		t.Fatal("黑洞服务器上的握手应超时失败")
	}
	if elapsed > 15*time.Second {
		t.Fatalf("无 deadline 的握手 %v 才失败，默认 10s 上界未生效", elapsed)
	}
	if elapsed < 5*time.Second {
		t.Fatalf("握手 %v 即失败，过早——似乎不是默认握手超时在起作用", elapsed)
	}
}

// TestNewTLCPTransport_DeadlineNotOverridden 锁定 Fix 6 的不覆盖分支：ctx
// 已带 1s deadline 时应按调用方的 1s 失效（而非 10s 默认值）。
func TestNewTLCPTransport_DeadlineNotOverridden(t *testing.T) {
	addr := blackHoleListener(t)
	tr, err := NewTLCPTransport(&tlcp.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := tr.DialTLSContext(ctx, "tcp", addr.String())
	elapsed := time.Since(start)
	if err == nil {
		_ = conn.Close()
		t.Fatal("deadline 内无法完成握手应失败")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("调用方 1s deadline 应先生效，实际 %v 后失败——默认值覆盖了调用方 deadline", elapsed)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("应返回 context.DeadlineExceeded，got: %v", err)
	}
}

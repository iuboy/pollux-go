package tlcp

// 2026-11 补审（T40）：空应用数据记录。
//
// OpenSSL 与 Tongsuo 在握手后的第一次应用数据写之前会发一条空记录（针对 CBC
// 攻击的 1/n-1 拆分）。Read 此前把空记录写进空缓冲区后直接返回，
// bytes.Buffer 对空缓冲区报 io.EOF——一条合法的、认证通过的空记录就让连接
// 看起来被对端关闭了。这也是 TLCP 与 Tongsuo 的应用数据此前不通的原因。

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// emptyRecord 发送一条空的应用数据记录（Write 对零长度输入不发记录，所以
// 直接走记录层）。
func emptyRecord(c *Conn) error {
	return c.inner.writeRecord(tlcpRecordApplicationData, nil)
}

// TestRead_SkipsEmptyApplicationDataRecords：空记录夹在数据前后都要被跳过，
// 数据照常读出，随后的 close_notify 仍然映射为 io.EOF。
func TestRead_SkipsEmptyApplicationDataRecords(t *testing.T) {
	for name, suites := range map[string][]uint16{
		"gcm": {SuiteECDHE_SM2_SM4_GCM_SM3},
		"cbc": {SuiteECDHE_SM2_SM4_CBC_SM3},
	} {
		t.Run(name, func(t *testing.T) {
			serverConfig, clientConfig := testConfig(t, suites)
			client, server := handshakeOverPipe(t, serverConfig, clientConfig)
			defer client.Close()

			data := []byte("payload after empty records\n")
			serverErr := make(chan error, 1)
			go func() {
				// net.Pipe 是同步的：每次写都要等对端读走。
				for range 3 {
					if err := emptyRecord(server); err != nil {
						serverErr <- err
						return
					}
				}
				if _, err := server.Write(data); err != nil {
					serverErr <- err
					return
				}
				if err := emptyRecord(server); err != nil {
					serverErr <- err
					return
				}
				serverErr <- server.Close() // close_notify
			}()

			got := make([]byte, len(data))
			if _, err := io.ReadFull(client, got); err != nil {
				t.Fatalf("read past empty records: %v", err)
			}
			if !bytes.Equal(got, data) {
				t.Fatalf("data mismatch: got %q, want %q", got, data)
			}
			// 空记录之后的 close_notify：仍然是对端正常关闭。
			if n, err := client.Read(got); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("Read after empty record + close_notify = (%d, %v), want (0, io.EOF)", n, err)
			}
			if err := <-serverErr; err != nil {
				t.Fatalf("server side: %v", err)
			}
		})
	}
}

// TestRead_EmptyRecordFloodIsBounded：连续空记录的数量有上限——否则对端可以
// 让 Read 的循环永远转下去（OpenSSL 的 MAX_EMPTY_RECORDS）。上限以内的空记录
// 之后仍能读出数据。
func TestRead_EmptyRecordFloodIsBounded(t *testing.T) {
	serverConfig, clientConfig := testConfig(t, []uint16{SuiteECDHE_SM2_SM4_GCM_SM3})
	client, server := handshakeOverPipe(t, serverConfig, clientConfig)
	defer client.Close()

	// 恰好上限条空记录，然后是数据：读得到。
	data := []byte("after the allowed run of empty records\n")
	serverErr := make(chan error, 1)
	go func() {
		for range tlcpMaxEmptyRecords {
			if err := emptyRecord(server); err != nil {
				serverErr <- err
				return
			}
		}
		_, err := server.Write(data)
		serverErr <- err
	}()
	got := make([]byte, len(data))
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatalf("read after %d empty records: %v", tlcpMaxEmptyRecords, err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("data mismatch: got %q, want %q", got, data)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server side: %v", err)
	}

	// 上限之外再来一条：报错，而不是继续等。
	go func() {
		for i := 0; i <= tlcpMaxEmptyRecords; i++ {
			if err := emptyRecord(server); err != nil {
				return // 对端已断开
			}
		}
	}()
	buf := make([]byte, 16)
	_, err := client.Read(buf)
	if err == nil || !strings.Contains(err.Error(), "consecutive empty records") {
		t.Fatalf("Read after more than %d empty records = %v, want the empty-record limit error", tlcpMaxEmptyRecords, err)
	}
}

// TestWrite_ZeroLengthSendsNothing：零长度写入不产生空记录（crypto/tls 语义）。
func TestWrite_ZeroLengthSendsNothing(t *testing.T) {
	serverConfig, clientConfig := testConfig(t, []uint16{SuiteECDHE_SM2_SM4_GCM_SM3})
	client, server := handshakeOverPipe(t, serverConfig, clientConfig)
	defer client.Close()

	if n, err := server.Write(nil); n != 0 || err != nil {
		t.Fatalf("Write(nil) = (%d, %v), want (0, nil)", n, err)
	}
	if n, err := server.Write([]byte{}); n != 0 || err != nil {
		t.Fatalf("Write(empty) = (%d, %v), want (0, nil)", n, err)
	}

	// 接着写一条真实数据，客户端一次读到它（前面没有被塞进空记录）。
	data := []byte("only record\n")
	serverErr := make(chan error, 1)
	go func() {
		_, err := server.Write(data)
		serverErr <- server.Close()
		_ = err
	}()
	got := make([]byte, len(data))
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("data mismatch: got %q, want %q", got, data)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

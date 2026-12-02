package service

import "testing"

func TestDialAddr(t *testing.T) {
	lnAddr := "127.0.0.1:10800"
	if err := Register(Entry{Tag: "only-exit", Kind: "socks", Addr: lnAddr}); err != nil {
		t.Fatal(err)
	}
	defer Unregister("only-exit")

	got, err := DialAddr("", "127.0.0.1:0")
	if err != nil || got != lnAddr {
		t.Fatalf("placeholder -> sole service: %q %v", got, err)
	}
	got, err = DialAddr("127.0.0.1:9", "127.0.0.1:0")
	if err != nil || got != "127.0.0.1:9" {
		t.Fatalf("explicit target wins: %q %v", got, err)
	}
	got, err = DialAddr("", "10.1.2.3:80")
	if err != nil || got != "10.1.2.3:80" {
		t.Fatalf("requested address wins: %q %v", got, err)
	}

	if err := Register(Entry{Tag: "other-exit", Kind: "http", Addr: "127.0.0.1:8080", SkipUDP: true}); err != nil {
		t.Fatal(err)
	}
	defer Unregister("other-exit")
	if _, err := DialAddr("", "127.0.0.1:0"); err == nil {
		t.Fatal("two services must not guess a forward target")
	}
}

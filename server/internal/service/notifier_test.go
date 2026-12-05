package service_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"singplane/server/internal/service"
)

type transport func(*http.Request) (*http.Response, error)

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) { return t(r) }
func TestTelegramDeliveryAndDebounce(t *testing.T) {
	database := fixture(t)
	execSQL(t, database, "UPDATE system_settings SET value='123:test-token' WHERE key='tg_bot_token'")
	execSQL(t, database, "UPDATE system_settings SET value='1234' WHERE key='tg_chat_id'")
	execSQL(t, database, "UPDATE system_settings SET value='true' WHERE key='tg_enabled'")
	messages := make(chan string, 4)
	mock := transport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "POST" || r.URL.Host != "api.telegram.org" || r.URL.Path != "/bot123:test-token/sendMessage" || r.FormValue("chat_id") != "1234" {
			t.Error("invalid Telegram request")
		}
		messages <- r.FormValue("text")
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
	})
	n := &service.Notifier{DB: database, Client: &http.Client{Transport: mock}}
	if err := n.TestTelegram(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := <-messages; got != "SingPlane · 测试通知" {
		t.Fatal(got)
	}
	n.Notify(service.Alert{Key: "test-key", Message: "quota"})
	n.Notify(service.Alert{Key: "test-key", Message: "duplicate"})
	n.Notify(service.Alert{Key: "other", Message: "other quota"})
	got := map[string]bool{}
	for i := 0; i < 2; i++ {
		select {
		case s := <-messages:
			got[s] = true
		case <-time.After(time.Second):
			t.Fatal("missing notification")
		}
	}
	if !got["SingPlane · quota"] || !got["SingPlane · other quota"] {
		t.Fatal(got)
	}
}

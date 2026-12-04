package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

var telegramToken = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)

type Notifier struct {
	DB     *sql.DB
	mu     sync.Mutex
	sent   map[string]time.Time
	Client *http.Client
}

func (n *Notifier) Notify(a Alert) {
	now := time.Now()
	n.mu.Lock()
	if n.sent == nil {
		n.sent = map[string]time.Time{}
	}
	for k, t := range n.sent {
		if now.Sub(t) > time.Hour {
			delete(n.sent, k)
		}
	}
	if _, ok := n.sent[a.Key]; ok {
		n.mu.Unlock()
		return
	}
	n.sent[a.Key] = now
	n.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := n.send(ctx, a.Message, false); err != nil {
			log.Printf("Telegram alert: %v", err)
		}
	}()
}
func (n *Notifier) TestTelegram(ctx context.Context) error {
	return n.send(ctx, "SingPlane test notification", true)
}
func (n *Notifier) send(ctx context.Context, msg string, test bool) error {
	s, err := Settings(ctx, n.DB)
	if err != nil {
		return err
	}
	if !test && s["tg_enabled"] != "true" {
		return nil
	}
	if !telegramToken.MatchString(s["tg_bot_token"]) || s["tg_chat_id"] == "" {
		return errors.New("configure a Telegram bot token and chat ID")
	}
	form := url.Values{"chat_id": {s["tg_chat_id"]}, "text": {msg}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.telegram.org/bot"+s["tg_bot_token"]+"/sendMessage", strings.NewReader(form.Encode()))
	if err != nil {
		return errors.New("invalid Telegram request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := n.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("Telegram connection failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("Telegram returned HTTP %d", resp.StatusCode)
	}
	var result struct{ OK bool }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil || !result.OK {
		return errors.New("Telegram did not confirm delivery")
	}
	return nil
}

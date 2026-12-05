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

const (
	maxNotifierSent  = 2048
	maxNotifierQueue = 64
)

type Notifier struct {
	DB     *sql.DB
	mu     sync.Mutex
	sent   map[string]time.Time
	queue  chan Alert
	once   sync.Once
	Client *http.Client
}

func (n *Notifier) startWorker() {
	n.once.Do(func() {
		n.queue = make(chan Alert, maxNotifierQueue)
		go func() {
			for a := range n.queue {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				if err := n.send(ctx, a.Message, false); err != nil {
					log.Printf("Telegram alert: %v", err)
				}
				cancel()
			}
		}()
	})
}

func (n *Notifier) Notify(a Alert) {
	now := time.Now()
	n.mu.Lock()
	if n.sent == nil {
		n.sent = map[string]time.Time{}
	}
	var oldestKey string
	var oldestTime time.Time
	for k, t := range n.sent {
		if now.Sub(t) > time.Hour {
			delete(n.sent, k)
		} else if oldestKey == "" || t.Before(oldestTime) {
			oldestKey, oldestTime = k, t
		}
	}
	if _, ok := n.sent[a.Key]; ok {
		n.mu.Unlock()
		return
	}
	if len(n.sent) >= maxNotifierSent && oldestKey != "" {
		delete(n.sent, oldestKey)
	}
	n.sent[a.Key] = now
	n.mu.Unlock()
	n.startWorker()
	select {
	case n.queue <- a:
	default:
		log.Printf("Telegram alert queue full; dropped key=%s", a.Key)
	}
}
func (n *Notifier) TestTelegram(ctx context.Context) error {
	return n.send(ctx, "测试通知", true)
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
	form := url.Values{"chat_id": {s["tg_chat_id"]}, "text": {"SingPlane · " + msg}}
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

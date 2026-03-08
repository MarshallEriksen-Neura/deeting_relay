package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var feishuReplayGuard = struct {
    mu      sync.Mutex
    entries map[string]time.Time
}{
    entries: make(map[string]time.Time),
}

// Relay configuration loaded from environment variables.
type RelayConfig struct {
    Addr                string
    SharedSecret        string
    FeishuCallbackSecret string
    FeishuAppID         string
    FeishuAppSecret     string
}

// RelayEvent represents a generic event that should be forwarded to a desktop agent.
type RelayEvent struct {
    ID             string          `json:"id"`
    Source         string          `json:"source"`
    Kind           string          `json:"kind"`
    ChatID         string          `json:"chat_id,omitempty"`
    ChatType       string          `json:"chat_type,omitempty"`
    MessageID      string          `json:"message_id,omitempty"`
    OpenMessageID  string          `json:"open_message_id,omitempty"`
    TenantKey      string          `json:"tenant_key,omitempty"`
    SenderType     string          `json:"sender_type,omitempty"`
    SenderOpenID   string          `json:"sender_open_id,omitempty"`
    SenderUserID   string          `json:"sender_user_id,omitempty"`
    Text           string          `json:"text,omitempty"`
    CallbackToken  string          `json:"callback_token,omitempty"`
    ActionEvent    string          `json:"action_event,omitempty"`
    ActionTag      string          `json:"action_tag,omitempty"`
    ActionName     string          `json:"action_name,omitempty"`
    ActionValue    json.RawMessage `json:"action_value,omitempty"`
    FormValue      json.RawMessage `json:"form_value,omitempty"`
    Mentions       []RelayMention  `json:"mentions,omitempty"`
    Raw            json.RawMessage `json:"raw,omitempty"`
    CreatedAt      time.Time       `json:"created_at"`
}

type RelayMention struct {
    Key     string `json:"key,omitempty"`
    Name    string `json:"name,omitempty"`
    OpenID  string `json:"open_id,omitempty"`
    UserID  string `json:"user_id,omitempty"`
}

// Agent represents a desktop client connected to the relay.
type Agent struct {
    ID        string
    Name      string
    CreatedAt time.Time
    LastSeen  time.Time
    Events    []*RelayEvent
}

// RelayState keeps a simple in-memory registry of agents and pending events.
type RelayState struct {
    mu               sync.Mutex
    agents           map[string]*Agent
    seenMessages     map[string]time.Time
    seenCallbacks    map[string]time.Time
    pendingCallbacks map[string]chan json.RawMessage
}

func NewRelayState() *RelayState {
    return &RelayState{
        agents:           make(map[string]*Agent),
        seenMessages:     make(map[string]time.Time),
        seenCallbacks:    make(map[string]time.Time),
        pendingCallbacks: make(map[string]chan json.RawMessage),
    }
}

func (s *RelayState) RegisterAgent(name string) *Agent {
    s.mu.Lock()
    defer s.mu.Unlock()
    id := randomID()
    now := time.Now().UTC()
    agent := &Agent{
        ID:        id,
        Name:      name,
        CreatedAt: now,
        LastSeen:  now,
        Events:    make([]*RelayEvent, 0),
    }
    s.agents[id] = agent
    return agent
}

func (s *RelayState) TouchAgent(id string) (*Agent, bool) {
    s.mu.Lock()
    defer s.mu.Unlock()
    agent, ok := s.agents[id]
    if !ok {
        return nil, false
    }
    agent.LastSeen = time.Now().UTC()
    return agent, true
}

func (s *RelayState) EnqueueEvent(event *RelayEvent) bool {
    s.mu.Lock()
    defer s.mu.Unlock()
    if len(s.agents) == 0 {
        return false
    }
    for _, agent := range s.agents {
        agent.Events = append(agent.Events, event)
    }
    return true
}

func (s *RelayState) PullEvents(agentID string, max int) ([]*RelayEvent, error) {
    s.mu.Lock()
    defer s.mu.Unlock()
    agent, ok := s.agents[agentID]
    if !ok {
        return nil, errors.New("agent_not_found")
    }
    agent.LastSeen = time.Now().UTC()
    if len(agent.Events) == 0 {
        return []*RelayEvent{}, nil
    }
    if max <= 0 || max > len(agent.Events) {
        max = len(agent.Events)
    }
    events := agent.Events[:max]
    // shrink slice
    remaining := make([]*RelayEvent, len(agent.Events)-max)
    copy(remaining, agent.Events[max:])
    agent.Events = remaining
    return events, nil
}

func (s *RelayState) pruneExpiredLocked(now time.Time) {
    for key, expireAt := range s.seenMessages {
        if now.After(expireAt) {
            delete(s.seenMessages, key)
        }
    }
    for key, expireAt := range s.seenCallbacks {
        if now.After(expireAt) {
            delete(s.seenCallbacks, key)
        }
    }
}

func (s *RelayState) RememberMessage(messageID string, ttl time.Duration) bool {
    messageID = strings.TrimSpace(messageID)
    if messageID == "" {
        return true
    }
    s.mu.Lock()
    defer s.mu.Unlock()
    now := time.Now().UTC()
    s.pruneExpiredLocked(now)
    if expireAt, exists := s.seenMessages[messageID]; exists && now.Before(expireAt) {
        return false
    }
    s.seenMessages[messageID] = now.Add(ttl)
    return true
}

func (s *RelayState) RememberCallback(callbackID string, ttl time.Duration) bool {
    callbackID = strings.TrimSpace(callbackID)
    if callbackID == "" {
        return true
    }
    s.mu.Lock()
    defer s.mu.Unlock()
    now := time.Now().UTC()
    s.pruneExpiredLocked(now)
    if expireAt, exists := s.seenCallbacks[callbackID]; exists && now.Before(expireAt) {
        return false
    }
    s.seenCallbacks[callbackID] = now.Add(ttl)
    return true
}

func (s *RelayState) BeginPendingCallback(eventID string) chan json.RawMessage {
    s.mu.Lock()
    defer s.mu.Unlock()
    ch := make(chan json.RawMessage, 1)
    s.pendingCallbacks[eventID] = ch
    return ch
}

func (s *RelayState) ResolvePendingCallback(eventID string, response json.RawMessage) bool {
    s.mu.Lock()
    ch, ok := s.pendingCallbacks[eventID]
    if ok {
        delete(s.pendingCallbacks, eventID)
    }
    s.mu.Unlock()
    if !ok {
        return false
    }
    ch <- response
    close(ch)
    return true
}

func (s *RelayState) CancelPendingCallback(eventID string) {
    s.mu.Lock()
    ch, ok := s.pendingCallbacks[eventID]
    if ok {
        delete(s.pendingCallbacks, eventID)
    }
    s.mu.Unlock()
    if ok {
        close(ch)
    }
}

// Feishu message reply client with simple in-memory token cache.
type FeishuClient struct {
    AppID     string
    AppSecret string

    mu          sync.Mutex
    accessToken string
    tokenExpire time.Time
}

func NewFeishuClient(appID, appSecret string) *FeishuClient {
    return &FeishuClient{AppID: appID, AppSecret: appSecret}
}

func (c *FeishuClient) getTenantAccessToken() (string, error) {
    c.mu.Lock()
    defer c.mu.Unlock()

    now := time.Now()
    if c.accessToken != "" && now.Before(c.tokenExpire) {
        return c.accessToken, nil
    }
    if c.AppID == "" || c.AppSecret == "" {
        return "", errors.New("feishu_app_not_configured")
    }

    body := map[string]string{
        "app_id":     c.AppID,
        "app_secret": c.AppSecret,
    }
    data, _ := json.Marshal(body)
    req, err := http.NewRequest(http.MethodPost, "https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal", strings.NewReader(string(data)))
    if err != nil {
        return "", err
    }
    req.Header.Set("Content-Type", "application/json; charset=utf-8")

    resp, err := http.DefaultClient.Do(req)
    if err != nil {
        return "", err
    }
    defer resp.Body.Close()

    if resp.StatusCode != http.StatusOK {
        return "", errors.New("feishu_auth_http_" + strconv.Itoa(resp.StatusCode))
    }
    var payload struct {
        Code            int    `json:"code"`
        Msg             string `json:"msg"`
        TenantToken     string `json:"tenant_access_token"`
        ExpireInSeconds int    `json:"expire"`
    }
    if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
        return "", err
    }
    if payload.Code != 0 || payload.TenantToken == "" {
        return "", errors.New("feishu_auth_code_" + strconv.Itoa(payload.Code))
    }
    ttl := payload.ExpireInSeconds
    if ttl <= 0 {
        ttl = 7200
    }
    c.accessToken = payload.TenantToken
    c.tokenExpire = now.Add(time.Duration(ttl-120) * time.Second)
    return c.accessToken, nil
}

func (c *FeishuClient) SendTextMessage(chatID, text string) error {
    token, err := c.getTenantAccessToken()
    if err != nil {
        return err
    }
    content, _ := json.Marshal(map[string]string{"text": text})
    body := map[string]any{
        "receive_id": chatID,
        "msg_type":   "text",
        "content":    string(content),
    }
    data, _ := json.Marshal(body)
    req, err := http.NewRequest(http.MethodPost, "https://open.feishu.cn/open-apis/im/v1/messages?receive_id_type=chat_id", strings.NewReader(string(data)))
    if err != nil {
        return err
    }
    req.Header.Set("Authorization", "Bearer "+token)
    req.Header.Set("Content-Type", "application/json; charset=utf-8")

    resp, err := http.DefaultClient.Do(req)
    if err != nil {
        return err
    }
    defer resp.Body.Close()
    if resp.StatusCode != http.StatusOK {
        return errors.New("feishu_send_http_" + strconv.Itoa(resp.StatusCode))
    }
    var payload struct {
        Code int    `json:"code"`
        Msg  string `json:"msg"`
    }
    if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
        return err
    }
    if payload.Code != 0 {
        return errors.New("feishu_send_code_" + strconv.Itoa(payload.Code)+": "+payload.Msg)
    }
    return nil
}

// HTTP request / response models

type registerAgentRequest struct {
    Name string `json:"name"`
}

type registerAgentResponse struct {
    AgentID string `json:"agent_id"`
}

type pullEventsResponse struct {
    Events []*RelayEvent `json:"events"`
}

type replyEventRequest struct {
    ReplyText        string          `json:"reply_text,omitempty"`
	ChatID           string          `json:"chat_id,omitempty"`
	CallbackResponse json.RawMessage `json:"callback_response,omitempty"`
}

// Helper to generate a simple random ID.
func randomID() string {
    const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
    b := make([]byte, 16)
    for i := range b {
        b[i] = letters[rand.Intn(len(letters))]
    }
    return string(b)
}

// Basic shared-secret auth for agent APIs.
func requireAgentAuth(cfg *RelayConfig, next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        secret := strings.TrimSpace(cfg.SharedSecret)
        if secret == "" {
            next(w, r)
            return
        }
        provided := strings.TrimSpace(r.Header.Get("X-Relay-Secret"))
        if provided == "" {
            http.Error(w, "missing relay secret", http.StatusUnauthorized)
            return
        }
        if !hmac.Equal([]byte(provided), []byte(secret)) {
            http.Error(w, "invalid relay secret", http.StatusUnauthorized)
            return
        }
        next(w, r)
    }
}

// Feishu event payload (simplified).
type feishuEventEnvelope struct {
    Type   string          `json:"type"`
    Schema string          `json:"schema"`
    Header json.RawMessage `json:"header"`
    Event  json.RawMessage `json:"event"`
}

type feishuEventHeader struct {
    EventType string `json:"event_type"`
    EventID   string `json:"event_id"`
    TenantKey string `json:"tenant_key"`
}

type feishuMessageEvent struct {
    TenantKey string `json:"tenant_key"`
    Sender    struct {
        SenderType string `json:"sender_type"`
        SenderID   struct {
            OpenID string `json:"open_id"`
            UserID string `json:"user_id"`
        } `json:"sender_id"`
        TenantKey string `json:"tenant_key"`
    } `json:"sender"`
    Message struct {
        MessageID   string          `json:"message_id"`
        MessageType string          `json:"message_type"`
        ChatID      string          `json:"chat_id"`
        ChatType    string          `json:"chat_type"`
        Content     json.RawMessage `json:"content"`
        Mentions    []struct {
            Key  string `json:"key"`
            Name string `json:"name"`
            ID   struct {
                OpenID string `json:"open_id"`
                UserID string `json:"user_id"`
            } `json:"id"`
        } `json:"mentions"`
    } `json:"message"`
}

type feishuCardCallbackEnvelope struct {
    Type      string `json:"type"`
    Challenge string `json:"challenge"`
    Schema    string `json:"schema"`
    Header    struct {
        EventID    string `json:"event_id"`
        Token      string `json:"token"`
        CreateTime string `json:"create_time"`
        EventType  string `json:"event_type"`
        TenantKey  string `json:"tenant_key"`
        AppID      string `json:"app_id"`
    } `json:"header"`
    Event struct {
        Operator struct {
            TenantKey string `json:"tenant_key"`
            UserID    string `json:"user_id"`
            OpenID    string `json:"open_id"`
            UnionID   string `json:"union_id"`
        } `json:"operator"`
        Token  string `json:"token"`
        Action struct {
            Value     json.RawMessage `json:"value"`
            Tag       string          `json:"tag"`
            Timezone  string          `json:"timezone"`
            Name      string          `json:"name"`
            FormValue json.RawMessage `json:"form_value"`
        } `json:"action"`
        Host         string `json:"host"`
        DeliveryType string `json:"delivery_type"`
        Context      struct {
            URL           string `json:"url"`
            PreviewToken  string `json:"preview_token"`
            OpenMessageID string `json:"open_message_id"`
            OpenChatID    string `json:"open_chat_id"`
        } `json:"context"`
    } `json:"event"`
}

type legacyFeishuCardCallback struct {
    Type          string `json:"type"`
    Challenge     string `json:"challenge"`
    OpenID        string `json:"open_id"`
    UserID        string `json:"user_id"`
    TenantKey     string `json:"tenant_key"`
    Token         string `json:"token"`
    OpenMessageID string `json:"open_message_id"`
    OpenChatID    string `json:"open_chat_id"`
    Action        struct {
        Value     json.RawMessage `json:"value"`
        Tag       string          `json:"tag"`
        Name      string          `json:"name"`
        FormValue json.RawMessage `json:"form_value"`
    } `json:"action"`
}

func extractFeishuText(content json.RawMessage) string {
    if len(content) == 0 {
        return ""
    }
    var raw any
    if err := json.Unmarshal(content, &raw); err != nil {
        return string(content)
    }
    switch v := raw.(type) {
    case map[string]any:
        if textVal, ok := v["text"].(string); ok {
            return textVal
        }
    case string:
        // content might itself be a JSON string
        s := strings.TrimSpace(v)
        if s == "" {
            return ""
        }
        var inner map[string]any
        if err := json.Unmarshal([]byte(s), &inner); err == nil {
            if textVal, ok := inner["text"].(string); ok {
                return textVal
            }
        }
        return s
    }
    return ""
}

func stripMentionKeys(text string, mentions []RelayMention) string {
    output := text
    for _, mention := range mentions {
        if mention.Key == "" {
            continue
        }
        output = strings.ReplaceAll(output, mention.Key, " ")
    }
    return output
}

func normalizeFeishuText(text string) string {
    return strings.Join(strings.Fields(strings.TrimSpace(text)), " ")
}

func relayMentionsFromFeishu(rawMentions []struct {
    Key  string `json:"key"`
    Name string `json:"name"`
    ID   struct {
        OpenID string `json:"open_id"`
        UserID string `json:"user_id"`
    } `json:"id"`
}) []RelayMention {
    if len(rawMentions) == 0 {
        return nil
    }
    mentions := make([]RelayMention, 0, len(rawMentions))
    for _, mention := range rawMentions {
        mentions = append(mentions, RelayMention{
            Key:    strings.TrimSpace(mention.Key),
            Name:   strings.TrimSpace(mention.Name),
            OpenID: strings.TrimSpace(mention.ID.OpenID),
            UserID: strings.TrimSpace(mention.ID.UserID),
        })
    }
    return mentions
}

func isBotMentioned(mentions []RelayMention) bool {
    return len(mentions) > 0
}

func defaultCardCallbackResponse(message string) map[string]any {
    return map[string]any{
        "toast": map[string]any{
            "type":    "info",
            "content": message,
        },
    }
}

func rememberFeishuReplay(timestamp, nonce, signature string, ttl time.Duration) bool {
    key := strings.TrimSpace(timestamp) + ":" + strings.TrimSpace(nonce) + ":" + strings.TrimSpace(signature)
    if key == "::" {
        return true
    }
    feishuReplayGuard.mu.Lock()
    defer feishuReplayGuard.mu.Unlock()
    now := time.Now().UTC()
    for entry, expireAt := range feishuReplayGuard.entries {
        if now.After(expireAt) {
            delete(feishuReplayGuard.entries, entry)
        }
    }
    if expireAt, exists := feishuReplayGuard.entries[key]; exists && now.Before(expireAt) {
        return false
    }
    feishuReplayGuard.entries[key] = now.Add(ttl)
    return true
}

// Optional signature verification for Feishu callbacks.
func verifyFeishuSignature(cfg *RelayConfig, r *http.Request, body []byte) error {
    secret := strings.TrimSpace(cfg.FeishuCallbackSecret)
    if secret == "" {
        return nil
    }
    timestamp := strings.TrimSpace(r.Header.Get("X-Lark-Request-Timestamp"))
    if timestamp == "" {
        timestamp = strings.TrimSpace(r.Header.Get("X-Lark-Timestamp"))
    }
    nonce := strings.TrimSpace(r.Header.Get("X-Lark-Request-Nonce"))
    if nonce == "" {
        nonce = strings.TrimSpace(r.Header.Get("X-Lark-Nonce"))
    }
    signature := strings.TrimSpace(r.Header.Get("X-Lark-Signature"))
    if timestamp == "" || nonce == "" || signature == "" {
        return errors.New("missing_feishu_signature_headers")
    }
    ts, err := strconv.ParseInt(timestamp, 10, 64)
    if err != nil {
        return errors.New("invalid_feishu_timestamp")
    }
    nowUnix := time.Now().Unix()
    if absInt64(nowUnix-ts) > int64((5 * time.Minute).Seconds()) {
        return errors.New("expired_feishu_timestamp")
    }
    if !rememberFeishuReplay(timestamp, nonce, signature, 5*time.Minute) {
        return errors.New("duplicate_feishu_callback")
    }

    payloads := []string{
        timestamp + nonce + string(body),
        timestamp + nonce + secret + string(body),
        timestamp + "\n" + nonce + "\n" + string(body),
    }
    candidates := make(map[string]struct{})
    for _, p := range payloads {
        mac := hmac.New(sha256.New, []byte(secret))
        mac.Write([]byte(p))
        digest := mac.Sum(nil)
        hexLower := strings.ToLower(fmt.Sprintf("%x", digest))
        candidates[hexLower] = struct{}{}
        b64 := base64.StdEncoding.EncodeToString(digest)
        candidates[b64] = struct{}{}
        urlSafe := strings.TrimRight(base64.URLEncoding.EncodeToString(digest), "=")
        candidates[urlSafe] = struct{}{}
    }
    if _, ok := candidates[signature]; ok {
        return nil
    }
    if _, ok := candidates[strings.ToLower(signature)]; ok {
        return nil
    }
    return errors.New("invalid_feishu_signature")
}

func main() {
    rand.Seed(time.Now().UnixNano())

    cfg := &RelayConfig{
        Addr:                 getenv("RELAY_HTTP_ADDR", ":8080"),
        SharedSecret:         os.Getenv("RELAY_SHARED_SECRET"),
        FeishuCallbackSecret: os.Getenv("FEISHU_CALLBACK_SECRET"),
        FeishuAppID:          os.Getenv("FEISHU_BOT_APP_ID"),
        FeishuAppSecret:      os.Getenv("FEISHU_BOT_APP_SECRET"),
    }

    state := NewRelayState()
    feishuClient := NewFeishuClient(cfg.FeishuAppID, cfg.FeishuAppSecret)

    mux := http.NewServeMux()

    // Agent registration.
    mux.HandleFunc("/agents/register", requireAgentAuth(cfg, func(w http.ResponseWriter, r *http.Request) {
        if r.Method != http.MethodPost {
            http.Error(w, "method_not_allowed", http.StatusMethodNotAllowed)
            return
        }
        var req registerAgentRequest
        if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
            http.Error(w, "invalid_request_body", http.StatusBadRequest)
            return
        }
        name := strings.TrimSpace(req.Name)
        if name == "" {
            name = "default"
        }
        agent := state.RegisterAgent(name)
        writeJSON(w, http.StatusOK, registerAgentResponse{AgentID: agent.ID})
    }))

    // Agent pull pending events.
    mux.HandleFunc("/agents/", requireAgentAuth(cfg, func(w http.ResponseWriter, r *http.Request) {
        // Expect paths like /agents/{agent_id}/pull or /agents/{agent_id}/events/{event_id}/reply
        path := strings.TrimPrefix(r.URL.Path, "/agents/")
        parts := strings.Split(path, "/")
        if len(parts) < 2 {
            http.NotFound(w, r)
            return
        }
        agentID := parts[0]
        if parts[1] == "pull" {
            if r.Method != http.MethodGet {
                http.Error(w, "method_not_allowed", http.StatusMethodNotAllowed)
                return
            }
            max := 0
            if v := r.URL.Query().Get("max"); v != "" {
                if n, err := strconv.Atoi(v); err == nil && n > 0 {
                    max = n
                }
            }
            events, err := state.PullEvents(agentID, max)
            if err != nil {
                http.Error(w, err.Error(), http.StatusNotFound)
                return
            }
            writeJSON(w, http.StatusOK, pullEventsResponse{Events: events})
            return
        }

        if len(parts) == 4 && parts[1] == "events" && parts[3] == "reply" {
            if r.Method != http.MethodPost {
                http.Error(w, "method_not_allowed", http.StatusMethodNotAllowed)
                return
            }
            eventID := parts[2]
            var req replyEventRequest
            if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
                http.Error(w, "invalid_request_body", http.StatusBadRequest)
                return
            }
            hasCallbackResponse := len(req.CallbackResponse) > 0 && strings.TrimSpace(string(req.CallbackResponse)) != "null"
            if hasCallbackResponse {
                state.ResolvePendingCallback(eventID, req.CallbackResponse)
            }
            if strings.TrimSpace(req.ReplyText) != "" {
                chatID := strings.TrimSpace(req.ChatID)
                if chatID == "" {
                    http.Error(w, "missing_chat_id", http.StatusBadRequest)
                    return
                }
                if err := feishuClient.SendTextMessage(chatID, req.ReplyText); err != nil {
                    log.Printf("relay: failed to send Feishu reply: %v\n", err)
                    http.Error(w, "feishu_send_failed", http.StatusBadGateway)
                    return
                }
            } else if !hasCallbackResponse {
                http.Error(w, "missing_reply_payload", http.StatusBadRequest)
                return
            }
            writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
            return
        }

        http.NotFound(w, r)
    }))

    // Feishu event callback.
    mux.HandleFunc("/feishu/events", func(w http.ResponseWriter, r *http.Request) {
        if r.Method != http.MethodPost {
            http.Error(w, "method_not_allowed", http.StatusMethodNotAllowed)
            return
        }
        body, err := io.ReadAll(r.Body)
        if err != nil {
            http.Error(w, "read_body_failed", http.StatusBadRequest)
            return
        }
        // URL verification
        var probe struct {
            Type      string `json:"type"`
            Challenge string `json:"challenge"`
        }
        _ = json.Unmarshal(body, &probe)
        if probe.Type == "url_verification" && probe.Challenge != "" {
            writeJSON(w, http.StatusOK, map[string]string{"challenge": probe.Challenge})
            return
        }

        if err := verifyFeishuSignature(cfg, r, body); err != nil {
            log.Printf("relay: feishu signature verify failed: %v\n", err)
            http.Error(w, "invalid_signature", http.StatusUnauthorized)
            return
        }

        var envelope feishuEventEnvelope
        if err := json.Unmarshal(body, &envelope); err != nil {
            http.Error(w, "invalid_payload", http.StatusBadRequest)
            return
        }
        var header feishuEventHeader
        _ = json.Unmarshal(envelope.Header, &header)
        if header.EventType != "im.message.receive_v1" {
            writeJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
            return
        }
        var ev feishuMessageEvent
        if err := json.Unmarshal(envelope.Event, &ev); err != nil {
            http.Error(w, "invalid_event", http.StatusBadRequest)
            return
        }
        senderType := strings.ToLower(strings.TrimSpace(ev.Sender.SenderType))
        if senderType != "user" {
            writeJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
            return
        }
        if strings.ToLower(ev.Message.MessageType) != "text" {
            writeJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
            return
        }
        chatID := strings.TrimSpace(ev.Message.ChatID)
        if chatID == "" {
            writeJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
            return
        }
        chatType := strings.ToLower(strings.TrimSpace(ev.Message.ChatType))
        mentions := relayMentionsFromFeishu(ev.Message.Mentions)
        if chatType == "group" || chatType == "supergroup" {
            if !isBotMentioned(mentions) {
                writeJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
                return
            }
        }
        text := extractFeishuText(ev.Message.Content)
        text = stripMentionKeys(text, mentions)
        text = normalizeFeishuText(text)
        if text == "" {
            writeJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
            return
        }
        if !state.RememberMessage(strings.TrimSpace(ev.Message.MessageID), 10*time.Minute) {
            writeJSON(w, http.StatusOK, map[string]string{"status": "ignored_duplicate"})
            return
        }

        eventID := header.EventID
        if strings.TrimSpace(ev.Message.MessageID) != "" {
            eventID = strings.TrimSpace(ev.Message.MessageID)
        } else if eventID == "" {
            eventID = randomID()
        }

        relayEvent := &RelayEvent{
            ID:           eventID,
            Source:       "feishu",
            Kind:         "chat",
            ChatID:       chatID,
            ChatType:     chatType,
            MessageID:    strings.TrimSpace(ev.Message.MessageID),
            OpenMessageID: "",
            TenantKey:    strings.TrimSpace(firstNonEmpty(ev.TenantKey, ev.Sender.TenantKey)),
            SenderType:   senderType,
            SenderOpenID: strings.TrimSpace(ev.Sender.SenderID.OpenID),
            SenderUserID: strings.TrimSpace(ev.Sender.SenderID.UserID),
            Text:         text,
            Mentions:     mentions,
            Raw:          json.RawMessage(body),
            CreatedAt:    time.Now().UTC(),
        }
        queued := state.EnqueueEvent(relayEvent)
        if !queued {
            log.Printf("relay: message event dropped because no desktop agents are registered\n")
            writeJSON(w, http.StatusOK, map[string]string{"status": "no_agents"})
            return
        }
        writeJSON(w, http.StatusOK, map[string]string{"status": "queued"})
    })

    mux.HandleFunc("/feishu/card/callback", func(w http.ResponseWriter, r *http.Request) {
        if r.Method != http.MethodPost {
            http.Error(w, "method_not_allowed", http.StatusMethodNotAllowed)
            return
        }
        body, err := io.ReadAll(r.Body)
        if err != nil {
            http.Error(w, "read_body_failed", http.StatusBadRequest)
            return
        }

        var probe struct {
            Type      string `json:"type"`
            Challenge string `json:"challenge"`
        }
        _ = json.Unmarshal(body, &probe)
        if probe.Type == "url_verification" && probe.Challenge != "" {
            writeJSON(w, http.StatusOK, map[string]string{"challenge": probe.Challenge})
            return
        }

        if err := verifyFeishuSignature(cfg, r, body); err != nil {
            log.Printf("relay: feishu card signature verify failed: %v\n", err)
            http.Error(w, "invalid_signature", http.StatusUnauthorized)
            return
        }

        var envelope feishuCardCallbackEnvelope
        if err := json.Unmarshal(body, &envelope); err != nil {
            http.Error(w, "invalid_payload", http.StatusBadRequest)
            return
        }
        eventType := strings.TrimSpace(envelope.Header.EventType)

        var legacy legacyFeishuCardCallback
        if eventType == "" {
            _ = json.Unmarshal(body, &legacy)
            if len(legacy.Action.Value) > 0 {
                eventType = "card.action.trigger_v1"
            }
        }
        if eventType != "card.action.trigger" && eventType != "card.action.trigger_v1" {
            writeJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
            return
        }

        eventID := strings.TrimSpace(envelope.Header.EventID)
        if eventID == "" {
            if eventType == "card.action.trigger_v1" {
                digest := sha256.Sum256(body)
                eventID = fmt.Sprintf("legacy_%x", digest[:8])
            } else {
                eventID = randomID()
            }
        }
        if !state.RememberCallback(eventID, 10*time.Minute) {
            writeJSON(w, http.StatusOK, defaultCardCallbackResponse("该操作已处理"))
            return
        }

        var actionEvent string
        actionValueRaw := envelope.Event.Action.Value
        formValueRaw := envelope.Event.Action.FormValue
        callbackToken := strings.TrimSpace(envelope.Event.Token)
        openMessageID := strings.TrimSpace(envelope.Event.Context.OpenMessageID)
        openChatID := strings.TrimSpace(envelope.Event.Context.OpenChatID)
        tenantKey := strings.TrimSpace(firstNonEmpty(envelope.Header.TenantKey, envelope.Event.Operator.TenantKey))
        senderOpenID := strings.TrimSpace(envelope.Event.Operator.OpenID)
        senderUserID := strings.TrimSpace(envelope.Event.Operator.UserID)
        actionTag := strings.TrimSpace(envelope.Event.Action.Tag)
        actionName := strings.TrimSpace(envelope.Event.Action.Name)

        if eventType == "card.action.trigger_v1" && len(actionValueRaw) == 0 {
            actionValueRaw = append(json.RawMessage(nil), legacy.Action.Value...)
            formValueRaw = append(json.RawMessage(nil), legacy.Action.FormValue...)
            callbackToken = strings.TrimSpace(firstNonEmpty(callbackToken, legacy.Token))
            openMessageID = strings.TrimSpace(firstNonEmpty(openMessageID, legacy.OpenMessageID))
            openChatID = strings.TrimSpace(firstNonEmpty(openChatID, legacy.OpenChatID))
            tenantKey = strings.TrimSpace(firstNonEmpty(tenantKey, legacy.TenantKey))
            senderOpenID = strings.TrimSpace(firstNonEmpty(senderOpenID, legacy.OpenID))
            senderUserID = strings.TrimSpace(firstNonEmpty(senderUserID, legacy.UserID))
            actionTag = strings.TrimSpace(firstNonEmpty(actionTag, legacy.Action.Tag))
            actionName = strings.TrimSpace(firstNonEmpty(actionName, legacy.Action.Name))
        }

        if len(actionValueRaw) > 0 {
            var actionValue map[string]any
            if err := json.Unmarshal(actionValueRaw, &actionValue); err == nil {
                if rawEvent, ok := actionValue["event"].(string); ok {
                    actionEvent = strings.TrimSpace(rawEvent)
                }
            }
        }

        responseCh := state.BeginPendingCallback(eventID)
        defer state.CancelPendingCallback(eventID)

        relayEvent := &RelayEvent{
            ID:            eventID,
            Source:        "feishu",
            Kind:          "card_action",
            ChatID:        openChatID,
            OpenMessageID: openMessageID,
            TenantKey:     tenantKey,
            SenderType:    "user",
            SenderOpenID:  senderOpenID,
            SenderUserID:  senderUserID,
            CallbackToken: callbackToken,
            ActionEvent:   actionEvent,
            ActionTag:     actionTag,
            ActionName:    actionName,
            ActionValue:   append(json.RawMessage(nil), actionValueRaw...),
            FormValue:     append(json.RawMessage(nil), formValueRaw...),
            Raw:           json.RawMessage(body),
            CreatedAt:     time.Now().UTC(),
        }
        if !state.EnqueueEvent(relayEvent) {
            writeJSON(w, http.StatusOK, defaultCardCallbackResponse("桌面端暂未连接，请稍后重试"))
            return
        }

        select {
        case response, ok := <-responseCh:
            if !ok || len(response) == 0 {
                writeJSON(w, http.StatusOK, map[string]any{})
                return
            }
            w.Header().Set("Content-Type", "application/json; charset=utf-8")
            w.WriteHeader(http.StatusOK)
            _, _ = w.Write(response)
        case <-time.After(2500 * time.Millisecond):
            writeJSON(w, http.StatusOK, map[string]any{})
        }
    })

    log.Printf("deeting-relay listening on %s\n", cfg.Addr)
    if err := http.ListenAndServe(cfg.Addr, mux); err != nil {
        log.Fatalf("server_error: %v", err)
    }
}

func absInt64(v int64) int64 {
    if v < 0 {
        return -v
    }
    return v
}

func getenv(key, def string) string {
    v := strings.TrimSpace(os.Getenv(key))
    if v == "" {
        return def
    }
    return v
}

func firstNonEmpty(values ...string) string {
    for _, value := range values {
        trimmed := strings.TrimSpace(value)
        if trimmed != "" {
            return trimmed
        }
    }
    return ""
}

func writeJSON(w http.ResponseWriter, status int, v any) {
    w.Header().Set("Content-Type", "application/json; charset=utf-8")
    w.WriteHeader(status)
    if err := json.NewEncoder(w).Encode(v); err != nil {
        log.Printf("relay: writeJSON failed: %v\n", err)
    }
}

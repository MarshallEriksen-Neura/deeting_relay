package main

import (
	"encoding/json"
	"testing"
	"time"
)

func TestStripMentionKeysAndNormalizeFeishuText(t *testing.T) {
	mentions := []RelayMention{
		{Key: "@_user_1"},
		{Key: "@_user_2"},
	}

	text := stripMentionKeys("@_user_1 hello   @_user_2 world", mentions)
	text = normalizeFeishuText(text)

	if text != "hello world" {
		t.Fatalf("expected normalized text to be %q, got %q", "hello world", text)
	}
}

func TestRelayStateDeduplicatesMessageAndCallbackIDs(t *testing.T) {
	state := NewRelayState()

	if !state.RememberMessage("msg-1", time.Minute) {
		t.Fatalf("first message should be accepted")
	}
	if state.RememberMessage("msg-1", time.Minute) {
		t.Fatalf("duplicate message should be rejected")
	}

	if !state.RememberCallback("cb-1", time.Minute) {
		t.Fatalf("first callback should be accepted")
	}
	if state.RememberCallback("cb-1", time.Minute) {
		t.Fatalf("duplicate callback should be rejected")
	}
}

func TestPendingCallbackResolution(t *testing.T) {
	state := NewRelayState()
	ch := state.BeginPendingCallback("evt-1")
	response := json.RawMessage(`{"toast":{"type":"success","content":"ok"}}`)

	if !state.ResolvePendingCallback("evt-1", response) {
		t.Fatalf("expected pending callback to resolve")
	}

	got, ok := <-ch
	if !ok {
		t.Fatalf("expected response channel to stay readable for one message")
	}
	if string(got) != string(response) {
		t.Fatalf("expected %s, got %s", string(response), string(got))
	}
}

func TestCanonicalRelayEventDeserializes(t *testing.T) {
	var event RelayEvent
	err := json.Unmarshal([]byte(`{
		"id":"evt-1",
		"platform":"feishu",
		"kind":"interaction",
		"conversation":{"id":"chat-1","kind":"group"},
		"sender":{"kind":"user","id":"ou_1"},
		"interaction":{"callback_id":"cb-1","action_id":"approve_tool","value":{"event":"approve_tool"}}
	}`), &event)
	if err != nil {
		t.Fatalf("expected canonical event to deserialize: %v", err)
	}

	if event.Platform != RelayPlatformFeishu {
		t.Fatalf("expected platform %q, got %q", RelayPlatformFeishu, event.Platform)
	}
	if event.Kind != RelayEventKindInteraction {
		t.Fatalf("expected kind %q, got %q", RelayEventKindInteraction, event.Kind)
	}
	if event.Conversation.ID != "chat-1" {
		t.Fatalf("expected conversation id chat-1, got %q", event.Conversation.ID)
	}
	if event.Interaction == nil || event.Interaction.CallbackID != "cb-1" {
		t.Fatalf("expected interaction callback id cb-1, got %#v", event.Interaction)
	}
}

func TestBuildFeishuMessageRelayEventMapsCanonicalFields(t *testing.T) {
	header := feishuEventHeader{
		EventType: "im.message.receive_v1",
		EventID:   "evt-1",
		TenantKey: "tenant-1",
	}
	var event feishuMessageEvent
	event.TenantKey = "tenant-1"
	event.Sender.SenderType = "user"
	event.Sender.SenderID.OpenID = "ou_123"
	event.Sender.SenderID.UserID = "u_123"
	event.Message.MessageID = "om_123"
	event.Message.ChatID = "oc_123"
	event.Message.ChatType = "group"
	event.Message.Content = json.RawMessage(`{"text":"hello world"}`)
	body := []byte(`{"header":{"event_id":"evt-1"},"event":{"message":{"chat_id":"oc_123"}}}`)

	relayEvent := buildFeishuMessageRelayEvent(header, event, body)

	if relayEvent.Platform != RelayPlatformFeishu {
		t.Fatalf("expected platform feishu, got %q", relayEvent.Platform)
	}
	if relayEvent.Kind != RelayEventKindMessage {
		t.Fatalf("expected message kind, got %q", relayEvent.Kind)
	}
	if relayEvent.Conversation.ID != "oc_123" {
		t.Fatalf("expected conversation id oc_123, got %q", relayEvent.Conversation.ID)
	}
	if relayEvent.Message == nil || relayEvent.Message.ID != "om_123" || relayEvent.Message.Text != "hello world" {
		t.Fatalf("unexpected canonical message mapping: %#v", relayEvent.Message)
	}
	if relayEvent.Sender.ID != "ou_123" {
		t.Fatalf("expected sender open id ou_123, got %q", relayEvent.Sender.ID)
	}
}

func TestCanonicalReplyRequestSerializesMessagesAndInteractionResponse(t *testing.T) {
	request := replyEventRequest{
		Messages: []RelayOutboundMessage{
			{
				Platform: RelayPlatformFeishu,
				Conversation: RelayConversationRef{
					ID:   "oc_123",
					Kind: "group",
				},
				ReplyTo: "om_123",
				Content: RelayMessageContent{
					Type: RelayMessageContentTypeText,
					Text: "hello",
				},
			},
		},
		InteractionResponse: &RelayInteractionResponse{
			Platform:   RelayPlatformFeishu,
			CallbackID: "cb_123",
			Payload:    json.RawMessage(`{"toast":{"type":"success","content":"ok"}}`),
		},
	}

	data, err := json.Marshal(request)
	if err != nil {
		t.Fatalf("expected canonical reply request to marshal: %v", err)
	}

	var payload map[string]any
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("expected marshaled request to stay valid json: %v", err)
	}

	if _, ok := payload["messages"]; !ok {
		t.Fatalf("expected canonical payload to include messages: %s", string(data))
	}
	if _, ok := payload["interaction_response"]; !ok {
		t.Fatalf("expected canonical payload to include interaction_response: %s", string(data))
	}
	if _, ok := payload["reply_text"]; ok {
		t.Fatalf("did not expect legacy reply_text field in canonical payload: %s", string(data))
	}
}

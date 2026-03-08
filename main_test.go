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

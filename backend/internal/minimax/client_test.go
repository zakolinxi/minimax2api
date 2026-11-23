package minimax

import (
	"encoding/base64"
	"errors"
	"io"
	"minimax2api/internal/config"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// --- frame parsing ---------------------------------------------------------

func TestParseFrameReadsDocumentedShape(t *testing.T) {
	frame := parseFrame(`data:{"type":6,"agent_message_chunk":{"msg_content":"你好"}}`)
	if frame.Data == nil {
		t.Fatalf("frame not parsed: %+v", frame)
	}
	if got := firstDeepString(frame.Data, contentKeys); got != "你好" {
		t.Fatalf("content = %q, want 你好", got)
	}
}

func TestParseFrameToleratesCRLFAndBlankData(t *testing.T) {
	frame := parseFrame("event:message\r\ndata:{\"type\":6}\r\n")
	if frame.Data == nil {
		t.Fatal("a CRLF-terminated frame should still parse")
	}
	if frame.Event != "message" {
		t.Fatalf("event = %q", frame.Event)
	}
}

// [DONE] is a terminator, not a payload, and must never be decoded as JSON.
func TestParseFrameLeavesDoneUnparsed(t *testing.T) {
	frame := parseFrame("data:[DONE]")
	if frame.Data != nil {
		t.Fatal("[DONE] must not be parsed into an object")
	}
	if frame.Raw != "[DONE]" {
		t.Fatalf("raw = %q", frame.Raw)
	}
}

// --- frame dispatch --------------------------------------------------------

func TestHandleFrameSplitsReasoningFromAnswer(t *testing.T) {
	client := &Client{}
	result := &Result{}
	var streamed, streamedThinking string
	opts := Options{
		OnDelta:    func(s string) { streamed += s },
		OnThinking: func(s string) { streamedThinking += s },
	}

	if err := client.handleFrame(`data:{"type":4,"thinking_chunk":{"reasoning_content":"想"}}`, opts, result); err != nil {
		t.Fatalf("thinking frame: %v", err)
	}
	if err := client.handleFrame(`data:{"type":6,"agent_message_chunk":{"msg_content":"答"}}`, opts, result); err != nil {
		t.Fatalf("content frame: %v", err)
	}

	if result.Thinking != "想" || streamedThinking != "想" {
		t.Fatalf("thinking = %q / %q, want 想", result.Thinking, streamedThinking)
	}
	if result.Text != "答" || streamed != "答" {
		t.Fatalf("text = %q / %q, want 答", result.Text, streamed)
	}
}

// The frame types are numeric and undocumented, so dispatch is driven by the
// payload keys. A renumbered event must still be understood.
func TestHandleFrameDoesNotDependOnTypeCode(t *testing.T) {
	client := &Client{}
	result := &Result{}
	if err := client.handleFrame(`data:{"type":9999,"agent_message_chunk":{"msg_content":"ok"}}`, Options{}, result); err != nil {
		t.Fatalf("frame: %v", err)
	}
	if result.Text != "ok" {
		t.Fatalf("text = %q, want ok", result.Text)
	}
}

func TestHandleFrameSurfacesUpstreamError(t *testing.T) {
	client := &Client{}
	err := client.handleFrame(`data:{"error_msg":"额度不足"}`, Options{}, &Result{})
	if err == nil || !strings.Contains(err.Error(), "额度不足") {
		t.Fatalf("err = %v, want the upstream message", err)
	}
}

// A success envelope carries status_code 0 and status_msg "success"; neither is
// an error and treating them as one would abort every healthy stream.
func TestHandleFrameIgnoresSuccessEnvelope(t *testing.T) {
	client := &Client{}
	frame := `data:{"status_msg":"success","base_resp":{"status_code":0,"status_msg":"success"}}`
	if err := client.handleFrame(frame, Options{}, &Result{}); err != nil {
		t.Fatalf("err = %v, want nil for a success frame", err)
	}
}

func TestHandleFrameRejectsNonZeroStatus(t *testing.T) {
	client := &Client{}
	err := client.handleFrame(`data:{"status_code":1004}`, Options{}, &Result{})
	if err == nil {
		t.Fatal("a non-zero status code should be reported as an error")
	}
}

func TestHandleFrameCapturesIdentifiers(t *testing.T) {
	client := &Client{}
	result := &Result{}
	frame := `data:{"session_id":"sess-1","message_id":"msg-2","agent_message_chunk":{"msg_content":"x"}}`
	if err := client.handleFrame(frame, Options{}, result); err != nil {
		t.Fatalf("frame: %v", err)
	}
	if result.SessionID != "sess-1" {
		t.Fatalf("session = %q", result.SessionID)
	}
	if result.MessageID != "msg-2" {
		t.Fatalf("message = %q", result.MessageID)
	}
}

// --- media collection ------------------------------------------------------

func TestCollectMediaFindsImageAndVideoURLs(t *testing.T) {
	client := &Client{}
	result := &Result{}
	frame := `data:{"agent_message_chunk":{"msg_content":""},"attachments":[` +
		`{"image_url":"https://cdn/a.png"},{"video_url":"https://cdn/b.mp4"},` +
		`{"avatar_url":"https://cdn/avatar.png"}]}`
	if err := client.handleFrame(frame, Options{}, result); err != nil {
		t.Fatalf("frame: %v", err)
	}

	if len(result.Media) != 2 {
		t.Fatalf("media = %+v, want exactly the image and the video", result.Media)
	}
	kinds := map[string]string{}
	for _, item := range result.Media {
		kinds[item.URL] = item.Kind
	}
	if kinds["https://cdn/a.png"] != "image" {
		t.Fatalf("image kind = %q", kinds["https://cdn/a.png"])
	}
	if kinds["https://cdn/b.mp4"] != "video" {
		t.Fatalf("video kind = %q", kinds["https://cdn/b.mp4"])
	}
}

// A bare "url" field is as likely to be an avatar or a citation as generated
// media, so it is deliberately ignored.
func TestCollectMediaIgnoresAmbiguousURLField(t *testing.T) {
	client := &Client{}
	result := &Result{}
	if err := client.handleFrame(`data:{"agent_message_chunk":{"msg_content":"x"},"url":"https://cdn/x.png"}`, Options{}, result); err != nil {
		t.Fatalf("frame: %v", err)
	}
	if len(result.Media) != 0 {
		t.Fatalf("media = %+v, want none", result.Media)
	}
}

func TestDedupeMediaCollapsesRepeats(t *testing.T) {
	items := []MediaRef{
		{Kind: "image", URL: "https://cdn/a.png?sig=1"},
		{Kind: "image", URL: "https://cdn/a.png?sig=2"},
		{Kind: "video", URL: "https://cdn/b.mp4"},
	}
	got := dedupeMedia(items)
	if len(got) != 2 {
		t.Fatalf("dedupeMedia = %+v, want 2 entries", got)
	}
}

// --- session id extraction -------------------------------------------------

func TestSessionIDFromAcceptsSeveralShapes(t *testing.T) {
	cases := []struct {
		body string
		want string
	}{
		{`{"session_id":"a"}`, "a"},
		{`{"data":{"session_id":"b"}}`, "b"},
		{`{"data":{"sessionId":"c"}}`, "c"},
		{`"d"`, "d"},
		{``, ""},
		{`   `, ""},
		{`{"base_resp":{"status_code":0}}`, ""},
	}
	for _, tc := range cases {
		if got := sessionIDFrom([]byte(tc.body)); got != tc.want {
			t.Errorf("sessionIDFrom(%q) = %q, want %q", tc.body, got, tc.want)
		}
	}
}

// TestSessionIDFromRefusesAnythingButJSON pins the fix for a bug that hid
// itself well: a wrong session path is answered by the SPA's catch-all route
// with **200 and a page of HTML**, and the extractor used to return that page as
// the session id. The result was a request URL containing an entire web page,
// which the edge rejected with a 400 that read like an upstream block — so the
// mistake pointed everywhere except at the path.
//
// Refusing to guess turns that into an honest failure at the source.
func TestSessionIDFromRefusesAnythingButJSON(t *testing.T) {
	cases := []string{
		`<!DOCTYPE html><html><head><title>MiniMax</title></head></html>`,
		`not json`,
		`<html>`,
		`{"unterminated":`,
	}
	for _, body := range cases {
		if got := sessionIDFrom([]byte(body)); got != "" {
			t.Errorf("sessionIDFrom(%.40q) = %q, want an empty id", body, got)
		}
	}
}

// --- token decoding --------------------------------------------------------

func jwtWithPayload(t *testing.T, payload string) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	body := base64.RawURLEncoding.EncodeToString([]byte(payload))
	return header + "." + body + ".signature"
}

func TestParseTokenExtractsIdentity(t *testing.T) {
	token := jwtWithPayload(t, `{"user_id":"42","email":"user@example.com","exp":1780470413}`)
	info, err := ParseToken(token)
	if err != nil {
		t.Fatalf("ParseToken: %v", err)
	}
	if info.UserID != "42" {
		t.Fatalf("user id = %q", info.UserID)
	}
	if info.Identifier() != "user@example.com" {
		t.Fatalf("identifier = %q", info.Identifier())
	}
	if info.Region != RegionGlobal {
		t.Fatalf("region = %q, want global for an email account", info.Region)
	}
	if !info.ExpiresAt.Equal(time.Unix(1780470413, 0)) {
		t.Fatalf("expiry = %v", info.ExpiresAt)
	}
}

// The agent site's token carries its stable identity under user.id, separate
// from the realUserID the signed endpoints want. Re-login compares this value
// to reject a token produced by another account on the shared profile.
func TestParseTokenExtractsNestedUserSubject(t *testing.T) {
	token := jwtWithPayload(t, `{"exp":1780470413,"user":{"id":"564969523382153222","name":"yaw9x"}}`)
	info, err := ParseToken(token)
	if err != nil {
		t.Fatalf("ParseToken: %v", err)
	}
	if info.Subject != "564969523382153222" {
		t.Fatalf("subject = %q, want the nested user.id", info.Subject)
	}
	if info.UserID != "" {
		t.Fatalf("user id = %q, want empty when only user.id is present", info.UserID)
	}
}

// A +86 number means the account lives on the mainland deployment, which is the
// only signal available without asking the upstream.
func TestParseTokenInfersMainlandFromPhone(t *testing.T) {
	token := jwtWithPayload(t, `{"user_id":"7","phone":"+8613800138000"}`)
	info, err := ParseToken(token)
	if err != nil {
		t.Fatalf("ParseToken: %v", err)
	}
	if info.Region != RegionCN {
		t.Fatalf("region = %q, want cn", info.Region)
	}
	if info.Identifier() != "+8613800138000" {
		t.Fatalf("identifier = %q", info.Identifier())
	}
}

// The mainland site hands out "realUserID+token" pairs, and operators paste
// them whole.
func TestParseTokenAcceptsUserIDPrefix(t *testing.T) {
	inner := jwtWithPayload(t, `{"user_id":"9","email":"a@b.c"}`)
	info, err := ParseToken("450234567894+" + inner)
	if err != nil {
		t.Fatalf("ParseToken: %v", err)
	}
	if info.Identifier() != "a@b.c" {
		t.Fatalf("identifier = %q", info.Identifier())
	}
}

func TestParseTokenRejectsGarbage(t *testing.T) {
	for _, raw := range []string{"", "not-a-token", "only.two"} {
		if _, err := ParseToken(raw); !errors.Is(err, ErrNotJWT) {
			t.Errorf("ParseToken(%q) err = %v, want ErrNotJWT", raw, err)
		}
	}
}

// A token with no identity claims still parses; it simply has nothing to label
// the account with, and the console falls back to the region prefix.
func TestParseTokenWithoutClaims(t *testing.T) {
	token := jwtWithPayload(t, `{"iat":1}`)
	info, err := ParseToken(token)
	if err != nil {
		t.Fatalf("ParseToken: %v", err)
	}
	if info.Identifier() != "" {
		t.Fatalf("identifier = %q, want empty", info.Identifier())
	}
	if info.Region != RegionGlobal {
		t.Fatalf("region = %q, want the global default", info.Region)
	}
}

// TestLoopbackHostsAreRecognised pins the decision that keeps a configured proxy
// from swallowing a request to a local upstream.
//
// A proxy is set to reach the internet, and an upstream on 127.0.0.1 is not on
// the internet. Routing it anyway gets `502` with an empty body back from the
// proxy, which reads as the upstream being down — the failure gives no hint that
// the request never left the machine.
func TestLoopbackHostsAreRecognised(t *testing.T) {
	loopback := []string{"127.0.0.1", "127.1.2.3", "localhost", "LOCALHOST", "::1"}
	for _, host := range loopback {
		if !isLoopbackHost(host) {
			t.Errorf("isLoopbackHost(%q) = false, want true", host)
		}
	}
	// The real upstreams, plus the shapes that merely look local.
	remote := []string{
		"agent.minimax.io", "agent.minimaxi.com",
		"127.0.0.1.example.com", // resolves elsewhere despite the prefix
		"10.0.0.1",              // private, but a proxy is the only way to reach it
		"", "0.0.0.0",
	}
	for _, host := range remote {
		if isLoopbackHost(host) {
			t.Errorf("isLoopbackHost(%q) = true, want false", host)
		}
	}
}

// A live turn reports every message twice, in two different shapes, and reading
// them the same way is what puts a bot's own prompt back into its replies. The
// frames below are copied from a real turn against agent-stream.minimax.io.
func TestHandleFrameIgnoresEchoAndClosingRestatement(t *testing.T) {
	client := &Client{}
	result := &Result{}
	var streamed, streamedThinking string
	opts := Options{
		OnDelta:    func(s string) { streamed += s },
		OnThinking: func(s string) { streamedThinking += s },
	}

	frames := []string{
		`data:{"type":10}`,
		`data:{"type":"query_collapse_view","query_collapse_view":{"query_key":"turn:abc","force_expanded":false}}`,
		// The caller's own turn, echoed. Whatever the gateway sent as `content`
		// comes back in here — for a bot that is the persona and the history.
		`data:{"type":2,"agent_message":{"msg_id":"446656746516712","role":"user","msg_type":1,"msg_content":"[系统指令] 你是小美\n用户：你好","source":"api"}}`,
		`data:{"type":6,"agent_message_chunk":{"msg_id":"msg-01a0","thinking_content":"The user just","chunk_index":0,"role":"assistant"}}`,
		`data:{"type":6,"agent_message_chunk":{"msg_id":"msg-01a0","msg_content":"Hey!","chunk_index":1,"role":"assistant"}}`,
		`data:{"type":6,"agent_message_chunk":{"msg_id":"msg-01a0","msg_content":" 你好呀","chunk_index":2,"role":"assistant"}}`,
		`data:{"type":6,"agent_message_chunk":{"msg_id":"msg-01a0","chunk_index":3,"finish":true,"finish_reason":"stop","role":"assistant"}}`,
		// The finished answer, restated whole.
		`data:{"type":2,"agent_message":{"msg_id":"msg-01a0","role":"assistant","msg_type":1,"msg_content":"Hey! 你好呀","thinking_content":"The user just","finish_reason":"stop"}}`,
	}
	for _, frame := range frames {
		if err := client.handleFrame(frame, opts, result); err != nil {
			t.Fatalf("handleFrame(%s): %v", frame, err)
		}
	}

	if result.Text != "Hey! 你好呀" {
		t.Fatalf("text = %q, want the model's answer alone", result.Text)
	}
	if streamed != result.Text {
		t.Fatalf("streamed = %q, want %q", streamed, result.Text)
	}
	if result.Thinking != "The user just" || streamedThinking != "The user just" {
		t.Fatalf("thinking = %q / %q, want the reasoning exactly once", result.Thinking, streamedThinking)
	}
	if result.StopReason != "stop" {
		t.Fatalf("stop reason = %q", result.StopReason)
	}
}

func TestHandleFrameDropsEchoWithoutAdoptingItLater(t *testing.T) {
	client := &Client{}
	result := &Result{}
	var streamed string
	opts := Options{OnDelta: func(s string) { streamed += s }}

	echo := `data:{"type":2,"agent_message":{"msg_id":"m1","role":"user","msg_type":1,"msg_content":"[系统指令] 人设\n用户：你好"}}`
	if err := client.handleFrame(echo, opts, result); err != nil {
		t.Fatalf("frame: %v", err)
	}

	client.adoptCompleted(opts, result)
	if result.Text != "" || streamed != "" {
		t.Fatalf("an echoed turn must never become the answer: text=%q streamed=%q", result.Text, streamed)
	}
}

func TestWholeMessageIsAFallbackOnly(t *testing.T) {
	client := &Client{}
	result := &Result{}
	opts := Options{}

	whole := `data:{"type":2,"agent_message":{"msg_id":"m2","role":"assistant","msg_type":1,"msg_content":"只有整条消息","finish_reason":"stop"}}`
	if err := client.handleFrame(whole, opts, result); err != nil {
		t.Fatalf("frame: %v", err)
	}
	if result.Text != "" || result.Completed != "只有整条消息" {
		t.Fatalf("a whole-message frame is a fallback, not a delta: text=%q completed=%q", result.Text, result.Completed)
	}

	var streamed string
	opts.OnDelta = func(s string) { streamed += s }
	client.adoptCompleted(opts, result)
	if result.Text != "只有整条消息" || streamed != "只有整条消息" {
		t.Fatalf("a stream that never chunked must still answer: text=%q streamed=%q", result.Text, streamed)
	}
}

func TestHandleFrameStillReadsUnknownShapes(t *testing.T) {
	client := &Client{}
	result := &Result{}
	if err := client.handleFrame(`data:{"some_future_chunk":{"msg_content":"新形状"}}`, Options{}, result); err != nil {
		t.Fatalf("frame: %v", err)
	}
	if result.Text != "新形状" {
		t.Fatalf("text = %q, want the tolerant path to keep reading it", result.Text)
	}
}

// A CRLF-framed stream used to fail to frame entirely: "\r\n\r\n" contains no
// "\n\n" substring, so the whole body fell through to the tail handler as one
// frame and the answer disappeared without an error.
func TestConsumeStreamFramesCRLF(t *testing.T) {
	c := &Client{settings: func() config.Settings {
		return config.DefaultSettings(t.TempDir())
	}}

	lf := "data:" + `{"type":6,"agent_message_chunk":{"msg_content":"回答"}}` + "\n\n" +
		`data:{"type":9,"finish_reason":"stop"}` + "\n\n"
	crlf := strings.ReplaceAll(lf, "\n", "\r\n")

	var deltas []string
	opts := Options{OnDelta: func(text string) { deltas = append(deltas, text) }}
	result := &Result{}
	if err := c.consumeStream(io.NopCloser(strings.NewReader(crlf)), opts, result); err != nil {
		t.Fatalf("consumeStream: %v", err)
	}
	if result.Text != "回答" {
		t.Fatalf("text = %q, want the CRLF-framed answer", result.Text)
	}
	if len(deltas) == 0 {
		t.Fatal("no delta reached the callback")
	}

	// Mixed endings (a proxy rewriting some lines) frame just as well.
	mixed := "data:" + `{"type":6,"agent_message_chunk":{"msg_content":"混合"}}` + "\r\n\n" +
		`data:{"type":9,"finish_reason":"stop"}` + "\n\r\n"
	result2 := &Result{}
	if err := c.consumeStream(io.NopCloser(strings.NewReader(mixed)), opts, result2); err != nil {
		t.Fatalf("consumeStream mixed: %v", err)
	}
	if result2.Text != "混合" {
		t.Fatalf("mixed text = %q", result2.Text)
	}
}

// A local proxy is a supported shape, and the proxy's own address is exempt
// from the private-address check so the proxy connection can dial. That
// exemption used to match on host alone: with a loopback proxy, every other
// port on 127.0.0.1 was exempt too, and a reference URL like
// http://127.0.0.1:<any port>/ walked straight back into the SSRF doorway.
func TestDownloadClientLocalProxyExemptionIsScopedToTheProxyPort(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secret local service"))
	}))
	defer target.Close()

	settings := config.DefaultSettings(t.TempDir())
	settings.Upstream.Proxy = "http://127.0.0.1:1" // a proxy port nothing answers on
	settings.Security.AllowPrivateFetch = false

	req, err := http.NewRequest(http.MethodGet, target.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = DownloadClient(settings).Do(req)
	if !errors.Is(err, ErrPrivateAddress) {
		t.Fatalf("err = %v, want ErrPrivateAddress — the exemption must not cover every port on the proxy's host", err)
	}
}

// The proxy's own address and port remain exempt, so a proxy connection still
// dials (verified up to the connection error, not a policy error).
func TestDownloadClientStillDialsTheProxyItself(t *testing.T) {
	settings := config.DefaultSettings(t.TempDir())
	settings.Upstream.Proxy = "http://127.0.0.1:1"
	settings.Security.AllowPrivateFetch = false

	req, err := http.NewRequest(http.MethodGet, "http://example.invalid/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = DownloadClient(settings).Do(req)
	if err == nil {
		t.Fatal("expected a dial failure (nothing listens on the proxy port)")
	}
	if errors.Is(err, ErrPrivateAddress) {
		t.Fatalf("the proxy's own address must be exempt from the private-address check: %v", err)
	}
}

// The model object carries two fields beyond the selector that this gateway
// used to omit: `reasoning` and `thinking.effort`. Both are optional — an unset
// pointer or an empty effort must not appear at all, because a fabricated value
// is a 400 with nothing in it to explain the guess.
func TestBuildMessageBodyCarriesReasoningAndEffort(t *testing.T) {
	settings := config.DefaultSettings(t.TempDir())

	reasoning := true
	body := buildMessageBody(settings, Options{
		Text:           "hi",
		Model:          "MiniMax-M3.1-Flash",
		Reasoning:      &reasoning,
		ThinkingEffort: "high",
		ContextLimit:   512000,
	}, "turn-1")

	model, ok := body["model"].(map[string]any)
	if !ok {
		t.Fatalf("model = %#v, want an object", body["model"])
	}
	if model["reasoning"] != true {
		t.Errorf("reasoning = %#v, want true", model["reasoning"])
	}
	thinking, ok := model["thinking"].(map[string]any)
	if !ok || thinking["effort"] != "high" {
		t.Errorf("thinking = %#v, want {effort: high}", model["thinking"])
	}
	if model["context_limit"] != 512000 {
		t.Errorf("context_limit = %#v", model["context_limit"])
	}

	// Nothing asked for, nothing sent.
	plain := buildMessageBody(settings, Options{Text: "hi", Model: "MiniMax-M3"}, "turn-2")
	selection, _ := plain["model"].(map[string]any)
	if _, found := selection["reasoning"]; found {
		t.Error("reasoning must be omitted when the caller says nothing")
	}
	if _, found := selection["thinking"]; found {
		t.Error("thinking must be omitted when no effort was asked for")
	}
}

// Tool invocations arrive inside the same chunk container as the text, split
// across frames: the name first, then the arguments as deltas. They are merged
// by id so a caller sees one entry per invocation rather than one per frame.
func TestHandleFrameCollectsToolCalls(t *testing.T) {
	client := &Client{}
	result := &Result{}

	frames := []string{
		`data:{"type":6,"agent_message_chunk":{"msg_id":"m1","role":"assistant","tool_calls":[{"id":"call-1","name":"video_generation","args":"","argsDelta":"{\"prompt\":","status":"running"}]}}`,
		`data:{"type":6,"agent_message_chunk":{"msg_id":"m1","role":"assistant","tool_calls":[{"id":"call-1","name":"video_generation","argsDelta":"\"cat\"}","status":"success","durationMs":1234}]}}`,
		`data:{"type":6,"agent_message_chunk":{"msg_id":"m1","role":"assistant","tool_calls":[{"id":"call-2","name":"web_search","args":"{\"q\":\"x\"}","status":"error","result":"boom"}]}}`,
	}
	for _, frame := range frames {
		if err := client.handleFrame(frame, Options{}, result); err != nil {
			t.Fatalf("handleFrame(%s): %v", frame, err)
		}
	}

	if len(result.ToolCalls) != 2 {
		t.Fatalf("tool calls = %#v, want two", result.ToolCalls)
	}
	first := result.ToolCalls[0]
	if first.ID != "call-1" || first.Name != "video_generation" {
		t.Errorf("first = %#v", first)
	}
	if first.Args != `{"prompt":"cat"}` {
		t.Errorf("args = %q, want the concatenated deltas", first.Args)
	}
	if first.Status != "success" || first.DurationMS != 1234 {
		t.Errorf("first = %#v, want the final status and duration", first)
	}
	second := result.ToolCalls[1]
	if second.ID != "call-2" || second.Result != "boom" {
		t.Errorf("second = %#v", second)
	}
}

// A text frame without tool_calls must not invent one, and an empty stream must
// leave the slice nil so the zero Result stays cheap to compare.
func TestHandleFrameWithoutToolCallsLeavesThemAlone(t *testing.T) {
	client := &Client{}
	result := &Result{}
	if err := client.handleFrame(`data:{"type":6,"agent_message_chunk":{"msg_content":"hi"}}`, Options{}, result); err != nil {
		t.Fatal(err)
	}
	if len(result.ToolCalls) != 0 {
		t.Fatalf("tool calls = %#v, want none", result.ToolCalls)
	}
}

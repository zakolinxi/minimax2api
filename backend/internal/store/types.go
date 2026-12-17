package store

import (
	"strings"
	"time"

	"minimax2api/internal/config"
)

// Account status values.
const (
	StatusActive   = "active"
	StatusCooldown = "cooldown"
	StatusDisabled = "disabled"
	StatusInvalid  = "invalid"
)

// Account kinds.
const (
	KindToken = "token"
	KindGuest = "guest"
	// KindMCode is a MiniMax Code desktop account: the OAuth device-flow
	// credential pair (mmoat_/mmort_) issued by account.minimax.io, not the
	// web agent's JWT. It speaks the Anthropic Messages API on
	// /mavis/api/v1/llm/v1/messages and never signs its requests, so it is a
	// separate routing lane rather than another way to hold the same token.
	KindMCode = "mcode"
)

// Model types.
//
// The distinction is not cosmetic: the gateway dispatches on it. A chat model
// goes to the conversation API unchanged; a video model is rewritten into a
// plugin reference with generation parameters attached, because MiniMax-H3 is
// not selectable as a model at all.
const (
	ModelTypeChat  = "chat"
	ModelTypeImage = "image"
	ModelTypeVideo = "video"
)

// Model upstream dispatch hints.
//
// Most values name a web-agent behaviour (`agent`, `chat`, `think`, `image`,
// `video`). UpstreamMCode names the other protocol entirely: the model is served
// by the MiniMax Code Messages API, which only a KindMCode account can reach. A
// catalogue entry carrying it is therefore also a routing constraint.
const (
	UpstreamMCode = "mcode"
)

// Account regions. MiniMax operates two deployments with separate account
// databases, and a token issued by one is rejected by the other, so the region
// has to travel with the account.
const (
	RegionCN     = "cn"
	RegionGlobal = "global"
)

// Quota describes the last probe of an account.
type Quota struct {
	SyncedAt  time.Time `json:"syncedAt"`
	Available bool      `json:"available"`
	LatencyMs int64     `json:"latencyMs"`
	Plan      string    `json:"plan"`
	Note      string    `json:"note"`
}

// Check-in outcome values stored on an account.
const (
	SigninOK      = "ok"      // claimed (or already claimed) today
	SigninAlready = "already" // upstream said today's credits were taken
	SigninFailed  = "failed"
	SigninSkipped = "skipped" // mainland account, disabled, or no fingerprint
	// SigninUnpaid means the claim was accepted and the points never arrived.
	//
	// It is a distinct state because the claim endpoint cannot express it: it
	// answers success either way. Only the credit grants can tell the two apart,
	// and only well after the fact — the balance takes a minute to catch up, so
	// this is decided by a later reading, never at claim time.
	SigninUnpaid = "unpaid"
)

// SigninDay is one slot of the seven-day check-in cycle.
type SigninDay struct {
	DayNo   int  `json:"dayNo"`
	Points  int  `json:"points"`
	Status  int  `json:"status"`
	IsToday bool `json:"isToday"`
}

// SigninPanel is the persisted view of the upstream check-in board. It is kept
// so the console can render the seven-day strip without calling upstream on
// every page load.
type SigninPanel struct {
	Scene int         `json:"scene"`
	Days  []SigninDay `json:"days"`
}

// Credit is the last observed balance.
//
// Total is the number that matters for routing. The upstream reports it inside
// op_credit_summary.total_remaining_amount; the flat fields beside it belong to
// the pre-migration credit system and read zero on every migrated account.
type Credit struct {
	Total     int    `json:"total"`
	Free      int    `json:"free"`
	Purchased int    `json:"purchased"`
	PlanName  string `json:"planName"`
	PlanType  int    `json:"planType"`
	// TokenPlanTier and TokenPlanExpiresAt are the subscription the plan-only
	// models require. Zero expiry means the upstream sent no date, not "never
	// expires" — an unknown date is treated as usable, an elapsed one is not.
	TokenPlanTier      string    `json:"tokenPlanTier"`
	TokenPlanExpiresAt time.Time `json:"tokenPlanExpiresAt"`
	SyncedAt           time.Time `json:"syncedAt"`
}

// Exhausted reports whether the balance is known to be spent.
func (c *Credit) Exhausted() bool {
	return c != nil && c.Total <= 0
}

// freePlanName is the membership label the upstream reports for an account
// without a paid plan. Everything else in plan_name counts as subscribed: the
// tiers above Free are the ones the video-quota models require.
const freePlanName = "Free"

// Subscribed reports whether the account currently holds a paid plan.
//
// The Token Plan reading wins when the upstream sent one: it is the
// subscription the plan-only models require, and its expiry is authoritative —
// a cached tier label must not keep an expired plan in rotation. An account
// with no reading is deliberately not treated as subscribed: "unknown" is not
// evidence of a plan. Readings that predate the Token Plan fields fall back to
// the membership name, which is what the console showed before.
func (a *Account) Subscribed() bool {
	if a == nil || a.Credit == nil {
		return false
	}
	tier := strings.TrimSpace(a.Credit.TokenPlanTier)
	if tier != "" && !strings.EqualFold(tier, freePlanName) {
		return a.Credit.TokenPlanExpiresAt.IsZero() || a.Credit.TokenPlanExpiresAt.After(time.Now())
	}
	plan := strings.TrimSpace(a.Credit.PlanName)
	return plan != "" && !strings.EqualFold(plan, freePlanName)
}

type Account struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Region string `json:"region"`
	// Token is the JWT lifted from the agent site's localStorage.
	Token string `json:"token"`
	// RefreshToken and TokenExpiresAt belong to a MiniMax Code (KindMCode)
	// account. The desktop client's access token is an opaque mmoat_ value that
	// lives ~12h; without the mmort_ refresh pair the account would go dark
	// after the first expiry and could only be repaired by hand.
	//
	// Both are stored exactly like Token: app.json is already secret material.
	RefreshToken   string    `json:"refreshToken,omitempty"`
	TokenExpiresAt time.Time `json:"tokenExpiresAt,omitempty"`
	// UserID is the account's realUserID. The mainland deployment expects it
	// alongside the token, and it doubles as a stable display identifier.
	UserID string `json:"userId"`
	// Identifier is a best-effort email or phone number decoded from the token,
	// used to tell accounts apart in the console.
	Identifier string `json:"identifier"`
	// Email and Password are the login credential the automatic re-login uses
	// when Token expires. The token is what every request rides on; these exist
	// so an expiry does not need an operator with a browser.
	//
	// Password is stored as-is in the state file, for the same reason Token is:
	// app.json is secret material already, and a ciphertext whose key has to sit
	// beside it protects nothing. It is never projected into an API view and
	// never written into an export — see AccountView and exportAccounts.
	Email    string `json:"email,omitempty"`
	Password string `json:"password,omitempty"`
	// AutoLogin lets the background loop re-login the account when its token is
	// invalid or close to expiry. Off unless the operator opted in.
	AutoLogin bool `json:"autoLogin,omitempty"`
	// LastLoginAt is the last automatic re-login attempt, successful or not, so
	// a broken password cannot turn into a request loop. LastLoginError is the
	// reason the last attempt failed; empty after a success.
	LastLoginAt    time.Time `json:"lastLoginAt,omitempty"`
	LastLoginError string    `json:"lastLoginError,omitempty"`
	// LoginFailCount counts consecutive automatic re-login failures. It is
	// separate from FailCount, which the pool uses for request failures, so a
	// request cooldown cannot stretch the login retry interval (or vice versa).
	// It resets on a successful login and is persisted so a restart does not
	// lose the backoff.
	LoginFailCount int `json:"loginFailCount,omitempty"`
	// AgentID pins the account to a specific agent; empty means use the global
	// default.
	AgentID string `json:"agentID"`
	// The three fields below form the browser fingerprint. They are not
	// cosmetic: the `yy` signature is computed over the query string built from
	// them, so a token must be replayed with the fingerprint it was issued to.
	DeviceID     string `json:"deviceID"`
	UUID         string `json:"uuid"`
	ScreenWidth  int    `json:"screenWidth"`
	ScreenHeight int    `json:"screenHeight"`
	// BaseURL optionally overrides the host for this account.
	BaseURL       string    `json:"baseURL"`
	Group         string    `json:"group"`
	Remark        string    `json:"remark"`
	Enabled       bool      `json:"enabled"`
	Priority      int       `json:"priority"`
	MaxConcurrent int       `json:"maxConcurrent"`
	Status        string    `json:"status"`
	CooldownUntil time.Time `json:"cooldownUntil"`
	FailCount     int       `json:"failCount"`
	SuccessCount  int       `json:"successCount"`
	LastUsedAt    time.Time `json:"lastUsedAt"`
	LastError     string    `json:"lastError"`
	CreatedAt     time.Time `json:"createdAt"`
	UpdatedAt     time.Time `json:"updatedAt"`
	Quota         *Quota    `json:"quota,omitempty"`
	// SigninAt is the last check-in attempt, successful or not. It doubles as
	// the scheduler's "already swept today" marker, which is why it is written
	// even on failure: a day where every account errored must not be retried on
	// every tick.
	SigninAt     time.Time    `json:"signinAt"`
	SigninStatus string       `json:"signinStatus"`
	SigninStreak int          `json:"signinStreak"`
	SigninPoints int          `json:"signinPoints"`
	SigninTotal  int64        `json:"signinTotal"`
	SigninError  string       `json:"signinError"`
	SigninPanel  *SigninPanel `json:"signinPanel,omitempty"`
	// Credit is the last observed balance, refreshed by the background poller
	// and by the sweep. It is advisory: routing only acts on it while it is
	// fresh (see Settings.CreditFresh).
	Credit *Credit `json:"credit,omitempty"`
}

// AccountView is the API representation. It is an explicit projection rather
// than an embedded struct so the raw token can never be serialised by accident.
type AccountView struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Kind           string    `json:"kind"`
	Region         string    `json:"region"`
	UserID         string    `json:"userId"`
	Identifier     string    `json:"identifier"`
	Email          string    `json:"email"`
	HasPassword    bool      `json:"hasPassword"`
	AutoLogin      bool      `json:"autoLogin"`
	LastLoginAt    time.Time `json:"lastLoginAt"`
	LastLoginError string    `json:"lastLoginError"`
	AgentID        string    `json:"agentID"`
	DeviceID       string    `json:"deviceID"`
	UUID           string    `json:"uuid"`
	ScreenWidth    int       `json:"screenWidth"`
	ScreenHeight   int       `json:"screenHeight"`
	BaseURL        string    `json:"baseURL"`
	Group          string    `json:"group"`
	Remark         string    `json:"remark"`
	Enabled        bool      `json:"enabled"`
	Priority       int       `json:"priority"`
	MaxConcurrent  int       `json:"maxConcurrent"`
	Status         string    `json:"status"`
	CooldownUntil  time.Time `json:"cooldownUntil"`
	FailCount      int       `json:"failCount"`
	SuccessCount   int       `json:"successCount"`
	LastUsedAt     time.Time `json:"lastUsedAt"`
	LastError      string    `json:"lastError"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
	// No omitempty: the console declares quota as a required field that may be
	// null, so the key must always be present. Omitting it would make the
	// property undefined instead of null and silently break strict checks.
	Quota        *Quota       `json:"quota"`
	SigninAt     time.Time    `json:"signinAt"`
	SigninStatus string       `json:"signinStatus"`
	SigninStreak int          `json:"signinStreak"`
	SigninPoints int          `json:"signinPoints"`
	SigninTotal  int64        `json:"signinTotal"`
	SigninError  string       `json:"signinError"`
	SigninPanel  *SigninPanel `json:"signinPanel"`
	Credit       *Credit      `json:"credit"`
	// Subscribed is projected rather than stored: it is derived from the last
	// membership sync, and a stored copy would be one more thing that can
	// disagree with the reading it came from.
	Subscribed  bool   `json:"subscribed"`
	TokenMasked string `json:"tokenMasked"`
	// HasRefreshToken and TokenExpiresAt describe a KindMCode account's
	// renewable credential without exposing either token.
	HasRefreshToken bool      `json:"hasRefreshToken,omitempty"`
	TokenExpiresAt  time.Time `json:"tokenExpiresAt,omitempty"`
	Inflight        int       `json:"inflight"`
}

// NewAccountView projects an account for API responses.
func NewAccountView(account *Account, inflight int) AccountView {
	return AccountView{
		ID: account.ID, Name: account.Name, Kind: account.Kind, Region: account.Region,
		UserID: account.UserID, Identifier: account.Identifier,
		Email: account.Email, HasPassword: account.Password != "",
		AutoLogin: account.AutoLogin, LastLoginAt: account.LastLoginAt,
		LastLoginError: account.LastLoginError,
		AgentID:        account.AgentID,
		DeviceID:       account.DeviceID, UUID: account.UUID,
		ScreenWidth: account.ScreenWidth, ScreenHeight: account.ScreenHeight,
		BaseURL: account.BaseURL, Group: account.Group, Remark: account.Remark,
		Enabled: account.Enabled, Priority: account.Priority,
		MaxConcurrent: account.MaxConcurrent, Status: account.Status,
		CooldownUntil: account.CooldownUntil, FailCount: account.FailCount,
		SuccessCount: account.SuccessCount, LastUsedAt: account.LastUsedAt,
		LastError: account.LastError, CreatedAt: account.CreatedAt, UpdatedAt: account.UpdatedAt,
		Quota: account.Quota, TokenMasked: MaskToken(account.Token), Inflight: inflight,
		HasRefreshToken: account.RefreshToken != "", TokenExpiresAt: account.TokenExpiresAt,
		SigninAt: account.SigninAt, SigninStatus: account.SigninStatus,
		SigninStreak: account.SigninStreak, SigninPoints: account.SigninPoints,
		SigninTotal: account.SigninTotal, SigninError: account.SigninError,
		SigninPanel: account.SigninPanel, Credit: account.Credit,
		Subscribed: account.Subscribed(),
	}
}

type ClientKey struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Key           string    `json:"key"`
	Enabled       bool      `json:"enabled"`
	RPMLimit      int       `json:"rpmLimit"`
	MaxConcurrent int       `json:"maxConcurrent"`
	TotalRequests int64     `json:"totalRequests"`
	CreatedAt     time.Time `json:"createdAt"`
	LastUsedAt    time.Time `json:"lastUsedAt"`
}

type Audit struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
	// Action and Detail mark a console-initiated mutation (login, password
	// change, account and key management). Gateway traffic leaves them empty;
	// they are optional so older entries serialise unchanged.
	Action           string `json:"action,omitempty"`
	Detail           string `json:"detail,omitempty"`
	KeyName          string `json:"keyName"`
	Model            string `json:"model"`
	AccountName      string `json:"accountName"`
	Status           int    `json:"status"`
	LatencyMs        int64  `json:"latencyMs"`
	FirstTokenMs     int64  `json:"firstTokenMs"`
	PromptTokens     int    `json:"promptTokens"`
	CompletionTokens int    `json:"completionTokens"`
	Stream           bool   `json:"stream"`
	Retries          int    `json:"retries"`
	IP               string `json:"ip"`
	UserAgent        string `json:"userAgent"`
	Error            string `json:"error"`
	RequestBody      string `json:"requestBody"`
	ResponseBody     string `json:"responseBody"`
}

type MediaItem struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`
	URL         string    `json:"url"`
	SourceURL   string    `json:"sourceUrl"`
	Prompt      string    `json:"prompt"`
	Model       string    `json:"model"`
	AccountName string    `json:"accountName"`
	CreatedAt   time.Time `json:"createdAt"`
}

type Admin struct {
	Username     string `json:"username"`
	PasswordHash string `json:"passwordHash"`
	Salt         string `json:"salt"`
}

type ModelConfig struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Upstream string `json:"upstream"`
	// UpstreamModel is the model identifier the upstream itself uses, when one
	// exists.
	//
	// It is not the same thing as Upstream. That field is a *local* dispatch
	// hint (`agent`, `chat`, `think`, `image`) and never leaves this process;
	// this one is a value the upstream recognises — `MiniMax-H3`, for instance,
	// which the video plugin expects to receive as a generation parameter.
	// Empty for the chat entries, which have no model selector to fill in.
	UpstreamModel string `json:"upstreamModel"`
	// Ratios, Resolutions and Durations are the generation values this model
	// accepts, and they belong to the entry for the same reason UpstreamModel
	// does: they are facts about the upstream, not policy about this gateway.
	//
	// They are per-model because they genuinely differ — the two H3 variants
	// offer different resolutions — while the console's video defaults are a
	// single global set. Without them a caller who asks for 2K on the 480P/768P
	// model, or who inherits a default the chosen model does not offer, sends a
	// value the upstream's own panel never sends.
	//
	// Empty means unconstrained rather than "accepts nothing"; see
	// minimax.VideoLimits for why an unread model is left that way.
	Ratios      []string `json:"ratios,omitempty"`
	Resolutions []string `json:"resolutions,omitempty"`
	Durations   []int    `json:"durations,omitempty"`
	// MaxReferences caps how many reference pictures a request may attach.
	//
	// Zero means unconstrained, which covers two different situations on
	// purpose: a model that takes any number, and a model whose limit has not
	// been read. Both are "the gateway will not refuse anything here", and that
	// is the only thing this field decides.
	MaxReferences int `json:"maxReferences,omitempty"`
	// ContextLimit is the context window the upstream uses when the caller
	// asks for nothing, and ContextWindows are the sizes it lets a caller pick.
	//
	// Both are facts about the upstream, like the video ranges: the config
	// endpoint reports `context_limit` and `context_window_options`, and a
	// request that names one of the options travels as `context_limit` in the
	// body's model object. Empty ContextWindows means there is no choice —
	// either the model offers one size or its options have not been read.
	ContextLimit   int   `json:"contextLimit,omitempty"`
	ContextWindows []int `json:"contextWindows,omitempty"`
	// EffortOptions and DefaultEffort mirror `effort_options` and
	// `default_effort` from the config endpoint. They describe the reasoning
	// effort levels the model accepts, which travel as `thinking.effort` on the
	// body's model object. Empty means the model exposes no effort control.
	EffortOptions []string `json:"effortOptions,omitempty"`
	DefaultEffort string   `json:"defaultEffort,omitempty"`
	// ThinkingMode mirrors the upstream's `thinking_config.mode`: "forced_on",
	// "switchable" or "forced_off". Empty means the model has no thinking
	// control and the gateway sends no variant for it.
	ThinkingMode string `json:"thinkingMode,omitempty"`
	Type         string `json:"type"`
	// SubscriptionOnly marks a model the upstream only serves to accounts with
	// a paid plan — the H3 pair since October 2026, and M4 since its December
	// 2026 launch. Routing filters the pool to subscribed accounts before
	// trying one, because a free account is charged for the turn and then
	// refused.
	SubscriptionOnly bool   `json:"subscriptionOnly,omitempty"`
	Enabled          bool   `json:"enabled"`
	Builtin          bool   `json:"builtin"`
	Description      string `json:"description"`
	Requests         int64  `json:"requests"`
	Tokens           int64  `json:"tokens"`
}

type State struct {
	Version    int             `json:"version"`
	Admin      Admin           `json:"admin"`
	Settings   config.Settings `json:"settings"`
	Accounts   []*Account      `json:"accounts"`
	ClientKeys []*ClientKey    `json:"clientKeys"`
	Audits     []*Audit        `json:"audits"`
	Media      []*MediaItem    `json:"media"`
	Models     []*ModelConfig  `json:"models"`
}

// BuiltinModels is the model catalogue exposed through /v1/models.
//
// The chat entries all reach the same upstream agent; a conversation cannot be
// routed to a different service by naming a different model. What an entry can
// do since the upstream grew a model selector is *name* the model, and that is
// what UpstreamModel carries: the id the upstream's own config endpoint lists
// for it. Whether that id is actually transmitted depends on the entry's kind —
// a video entry writes it into the generation-options block, while the chat
// body's `model` object is filled from the console's template, because the
// selector's own serialisation has never been captured; see buildMessageBody.
// An entry without an id — `minimax-agent` — sends no model field at all,
// exactly as every build before the selector did. Thinking is no longer an
// entry of its own: it is the `thinking` request field, carried as the model
// object's `variant` (see thinkingVariant in the gateway).
//
// The ids below are the ones that endpoint currently lists
// (`MiniMax-M4`, `DeepSeek-Flash`, `MiniMax-M3.1-Flash`, `MiniMax-M3`). It is
// authoritative in both directions: when M3.1-Flash went from preview to
// general availability in October 2026, M2.7 and M2.7-highspeed disappeared
// from it, and the catalogue follows rather than keeping dead labels. The same
// rule added M4 and DeepSeek-Flash when they appeared. Installs that froze the
// old list are handled by
// retiredBuiltinModels. The global model-field template can still override or
// extend any of this; see buildMessageBody.
//
// The video entries are different in kind. MiniMax-H3 is not reachable as a
// chat model at all — it is a plugin the agent calls server-side, selected by
// mentioning the plugin in the message text. What the model entry carries is
// therefore not a routing decision but the *generation parameter*: the value
// that goes into the `<video-generation-options>` block.
func BuiltinModels() []*ModelConfig {
	return []*ModelConfig{
		{
			ID: "minimax-agent", Name: "MiniMax Agent", Upstream: "agent", Type: ModelTypeChat,
			Enabled: true, Builtin: true, Description: "通用 Agent，自动规划并调用工具",
		},
		{
			// The 2.74T-parameter flagship, launched 2026-12-03 with a 1M
			// context and native image/video input.
			//
			// One window only, so ContextWindows is left empty: there is no
			// choice for the gateway to snap a caller's number to, and a
			// request for anything smaller still travels as the 1M the model
			// actually has. Thinking is forced on — the published effort
			// ladder starts at `low` rather than at an off state, and the
			// upstream default is already `max` — so `thinking:false` is
			// answered with the only variant there is instead of a value the
			// upstream would reject.
			ID: "minimax-m4", Name: "MiniMax M4", Upstream: "chat",
			UpstreamModel: "MiniMax-M4", Type: ModelTypeChat,
			Enabled: true, Builtin: true, SubscriptionOnly: true,
			ContextLimit: 1000000, ThinkingMode: "forced_on",
			EffortOptions: []string{"low", "medium", "high", "xhigh", "max"},
			DefaultEffort: "max",
			Description:   "新一代旗舰，原生多模态（图/视频输入），上下文 1M；强制思考，默认 max 档；仅限 M Plan 订阅账号",
		},
		{
			// DeepSeek-Flash-1214 is the non-MiniMax chat model the selector
			// lists beside M4. One catalogue line, same as M4's: 400K default
			// with an optional 1M window, forced thinking, and the effort ladder
			// from `default` through `max` (upstream default is `default`).
			ID: "deepseek-flash", Name: "DeepSeek Flash", Upstream: "chat",
			UpstreamModel: "DeepSeek-Flash", Type: ModelTypeChat,
			Enabled: true, Builtin: true,
			ContextLimit: 400000, ContextWindows: []int{400000, 1000000}, ThinkingMode: "forced_on",
			EffortOptions: []string{"default", "low", "medium", "high", "xhigh", "max"},
			DefaultEffort: "default",
			Description:   "DeepSeek-Flash-1214，强制思考；上下文 400K，可切 1M（更费额度）",
		},
		{
			ID: "minimax-m3.1-flash", Name: "MiniMax M3.1 Flash", Upstream: "chat",
			UpstreamModel: "MiniMax-M3.1-Flash", Type: ModelTypeChat,
			Enabled: true, Builtin: true,
			// The upstream's own picker offers 512K and 1M, with 1M flagged
			// "higher_usage". Thinking is forced on for this model, so there is
			// no toggle to honour — a caller asking for it off still gets it on.
			// The effort levels are the ones `/config` lists; the upstream calls
			// "default" the default.
			ContextLimit: 512000, ContextWindows: []int{512000, 1000000}, ThinkingMode: "forced_on",
			EffortOptions: []string{"default", "low", "medium", "high", "xhigh", "max"},
			DefaultEffort: "default",
			Description:   "最新旗舰 Flash，强制思考；上下文 512K，可切 1M（更费额度）",
		},
		{
			ID: "minimax-m3", Name: "MiniMax M3", Upstream: "chat", UpstreamModel: "MiniMax-M3", Type: ModelTypeChat,
			Enabled: true, Builtin: true,
			// Switchable, defaulting to on upstream; the gateway sends an
			// explicit variant so `thinking:false` can actually turn it off.
			// 400000 is what `/config` reports, not the 450000 this entry used
			// to guess.
			ContextLimit: 400000, ThinkingMode: "switchable",
			Description: "上一代旗舰，思考可开关（`thinking`）",
		},
		{
			// M4 on the Code lane. Not marked SubscriptionOnly like the web
			// entry: the lane is already a MiniMax Code account by definition
			// (`Upstream` decides the credential type before any plan check
			// runs), and the plan flag reads the web account's Token Plan,
			// which an mcode account does not carry.
			ID: "mcode-m4", Name: "MiniMax Code M4", Upstream: UpstreamMCode,
			UpstreamModel: "MiniMax-M4", Type: ModelTypeChat,
			Enabled: true, Builtin: true,
			ContextLimit: 1000000, ThinkingMode: "forced_on",
			EffortOptions: []string{"low", "medium", "high", "xhigh", "max"},
			DefaultEffort: "max",
			Description:   "MiniMax Code 订阅额度（Anthropic Messages），M4 旗舰，1M 上下文，默认 max 思考档",
		},
		{
			// The MiniMax Code lane. Same product, different protocol: an OAuth
			// bearer instead of the web JWT, and the Anthropic Messages endpoint
			// instead of the agent session API. The ids are deliberately distinct
			// from the web entries above so a caller can choose the lane, and the
			// pool routes on Upstream rather than on the id.
			ID: "mcode-m3.1-flash", Name: "MiniMax Code M3.1 Flash", Upstream: UpstreamMCode,
			UpstreamModel: "MiniMax-M3.1-Flash", Type: ModelTypeChat,
			Enabled: true, Builtin: true,
			ContextLimit: 512000, ContextWindows: []int{512000, 1000000}, ThinkingMode: "forced_on",
			EffortOptions: []string{"default", "low", "medium", "high", "xhigh", "max"},
			DefaultEffort: "default",
			Description:   "MiniMax Code 订阅额度（Anthropic Messages），需要 mcode 账号",
		},
		{
			ID: "mcode-m3", Name: "MiniMax Code M3", Upstream: UpstreamMCode,
			UpstreamModel: "MiniMax-M3", Type: ModelTypeChat,
			Enabled: true, Builtin: true,
			ContextLimit: 512000, ThinkingMode: "switchable",
			Description: "MiniMax Code 订阅额度，上一代旗舰，思考可开关",
		},
		{
			ID: "minimax-image", Name: "MiniMax Image", Upstream: "image", Type: ModelTypeImage,
			Enabled: true, Builtin: true, Description: "图像生成",
		},
		{
			ID: "minimax-h3", Name: "MiniMax H3.0", Upstream: "video", UpstreamModel: "MiniMax-H3",
			Type: ModelTypeVideo, Enabled: true, Builtin: true, SubscriptionOnly: true,
			Ratios: videoRatios(), Resolutions: []string{"768P", "2K"}, Durations: videoDurations(),
			Description: "视频生成，质量优先；需订阅账号（Token Plan）；支持多模态参考",
		},
		{
			ID: "minimax-h3-max", Name: "MiniMax H3 Max", Upstream: "video", UpstreamModel: "MiniMax-H3-Max",
			Type: ModelTypeVideo, Enabled: true, Builtin: true,
			SubscriptionOnly: true,
			Ratios:           videoRatios(), Resolutions: []string{"480P", "768P"}, Durations: videoDurations(),
			// Two, because this variant animates a first and a last frame
			// rather than taking a reference set. A third picture has nowhere
			// to go, and the plugin's answer to a parameter it cannot use is to
			// ask the caller which one they meant — nobody can answer.
			MaxReferences: 2,
			// The resolutions and durations used to be spelled out here. They
			// are structured fields now, and a fact stated twice is a fact that
			// will disagree with itself eventually — the console renders the
			// ranges from the fields, so the prose no longer repeats them.
			Description: "视频生成，约 20 秒完成；需订阅账号（Token Plan）；仅支持文生视频与首/尾帧",
		},
		{
			// Hailuo carries no limits on purpose: its parameter panel has not
			// been read, and a range invented from the H3 variants would reject
			// requests this model may well accept. See minimax.VideoLimits.
			ID: "minimax-hailuo-2-3", Name: "MiniMax Hailuo 2.3", Upstream: "video",
			UpstreamModel: "MiniMax-Hailuo-2.3",
			Type:          ModelTypeVideo, Enabled: true, Builtin: true,
			Description: "视频生成，成本更低；可用 Token Plan；输出无声视频",
		},
	}
}

// videoRatios and videoDurations are the values both H3 variants offer.
//
// They are functions rather than shared slices because every catalogue entry is
// serialised into the state file: two entries pointing at one backing array
// would be a latent aliasing bug for no gain.
func videoRatios() []string {
	return []string{"21:9", "16:9", "4:3", "1:1", "3:4", "9:16"}
}

// videoDurations is the whole-second range the panel offers, listed rather than
// expressed as bounds so that a gap — some models skip values — stays
// expressible without a second representation.
func videoDurations() []int {
	return []int{5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
}

// legacyModelDescriptions are built-in descriptions this release replaced.
// They are only rewritten while the stored text still matches exactly, so an
// operator's own wording is never overwritten.
var legacyModelDescriptions = map[string]string{
	"minimax-h3":     "视频生成，质量优先；消耗账号积分，不占用 Token Plan；支持多模态参考",
	"minimax-h3-max": "视频生成，约 20 秒完成；仅支持文生视频与首/尾帧",
}

// legacyContextLimits are context sizes a previous release shipped that the
// upstream reports differently.
//
// A correction is not the same thing as the backfills above: the stored value
// is non-zero, so the "adopt only when empty" rule leaves it in place, and
// every existing install would keep advertising a window the model does not
// have. It is safe to overwrite because the console's model editor writes
// `enabled`, `name` and `description` and nothing else — a non-default value
// can only be a frozen guess from an earlier release, never an operator's
// choice.
var legacyContextLimits = map[string]struct{ legacy, current int }{
	// 450000 was this gateway's own estimate; `/config` reports 400000.
	"minimax-m3": {legacy: 450000, current: 400000},
}

// retiredBuiltinModels are catalogue ids the upstream no longer offers.
//
// M2.7 and its highspeed sibling were dropped when M3.1-Flash went from preview
// to general availability (October 2026), and the preview id was renamed to the
// released one. They are listed here rather than simply deleted from
// BuiltinModels because deletion alone does nothing to an existing install: the
// stored list is never pruned, so the dead entries would stay on screen forever
// while new installs never see them.
var retiredBuiltinModels = map[string]struct{}{
	"minimax-m2.7":               {},
	"minimax-m2.7-highspeed":     {},
	"minimax-m3.1-flash-preview": {},
	// Thinking stopped being a model and became the `thinking` request field.
	// Keeping the entry would offer a second name for the same model, and the
	// old id carried no model of its own — it only asked the adapter to surface
	// the reasoning stream.
	"minimax-m3-thinking": {},
}

// MergeBuiltinModels adds any built-in entry the stored catalogue is missing,
// and retires entries the upstream has dropped.
//
// Without the merge a new built-in never reaches an existing install. `Open`
// only seeds the catalogue when it is *empty*, so on every install that already
// has models the list is whatever that install first froze — and a release that
// adds a model would ship it to new users only, with no symptom on anyone
// else's machine. That is the same trap the settings defaults fall into; the
// difference is that here the fix has to be a merge, because the stored list is
// also where the operator's own enable/disable choices and usage counters live
// and must not be replaced.
//
// Retirement is unconditional. A built-in whose upstream id is gone cannot
// serve anything, and a catalogue entry is exactly what every client puts in
// its picker — keeping one "for the history" advertises a model that no longer
// exists. The history is not lost with it: the audit log records the model id
// and the token counts of every call, so dropping the entry removes a label,
// not a record.
//
// Entries already present are left exactly as stored. Only the *existence* of a
// built-in is enforced, never its state — with one deliberate exception: fields
// the stored copy is missing are adopted from the built-in. Those are the
// upstream model id, the three generation ranges and the reference cap, and the
// argument is the same for all of them: the console's model editor writes
// `enabled`, `name` and
// `description` and nothing else, so an empty value on a built-in entry can
// never be the operator's intent — it is always the freeze of a default from
// before that entry carried the field. The same argument repairs settings in
// Normalize, and it applies with more force here: these fields are not reachable
// by any other route at all.
func MergeBuiltinModels(models []*ModelConfig) ([]*ModelConfig, bool) {
	changed := false
	kept := models[:0]
	for _, model := range models {
		if model != nil && model.Builtin {
			if _, retired := retiredBuiltinModels[model.ID]; retired {
				changed = true
				continue
			}
		}
		kept = append(kept, model)
	}
	models = kept

	builtinByID := make(map[string]*ModelConfig)
	for _, builtin := range BuiltinModels() {
		builtinByID[builtin.ID] = builtin
	}
	known := make(map[string]struct{}, len(models))
	for _, model := range models {
		if model != nil && model.ID != "" {
			known[model.ID] = struct{}{}
		}
	}
	for _, model := range models {
		if model == nil || !model.Builtin {
			continue
		}
		builtin, ok := builtinByID[model.ID]
		if !ok {
			continue
		}
		if builtin.UpstreamModel != "" && model.UpstreamModel == "" {
			model.UpstreamModel = builtin.UpstreamModel
			changed = true
		}
		// The generation ranges are adopted under the same argument as the
		// upstream id, and they need it more: a missing range is not a visible
		// gap but a silent one. The gateway would simply stop repairing
		// unsupported values on every install that predates this release, with
		// nothing on screen to say the feature was off.
		if len(model.Ratios) == 0 && len(builtin.Ratios) > 0 {
			model.Ratios = builtin.Ratios
			changed = true
		}
		if len(model.Resolutions) == 0 && len(builtin.Resolutions) > 0 {
			model.Resolutions = builtin.Resolutions
			changed = true
		}
		if len(model.Durations) == 0 && len(builtin.Durations) > 0 {
			model.Durations = builtin.Durations
			changed = true
		}
		// Zero is a legitimate value here — "unconstrained" — so this cannot
		// distinguish an operator's deliberate zero from a stale one. It does
		// not have to: the console cannot write the field at all, and the
		// adoption only ever installs a cap the built-in already declares.
		if model.MaxReferences == 0 && builtin.MaxReferences > 0 {
			model.MaxReferences = builtin.MaxReferences
			changed = true
		}
		// Same argument as the video ranges: an install that froze the
		// catalogue before these fields existed would otherwise keep answering
		// with the upstream default and refuse to offer 1M, with nothing on
		// screen saying why.
		if model.ContextLimit == 0 && builtin.ContextLimit > 0 {
			model.ContextLimit = builtin.ContextLimit
			changed = true
		}
		if len(model.ContextWindows) == 0 && len(builtin.ContextWindows) > 0 {
			model.ContextWindows = builtin.ContextWindows
			changed = true
		}
		if model.ThinkingMode == "" && builtin.ThinkingMode != "" {
			model.ThinkingMode = builtin.ThinkingMode
			changed = true
		}
		// The effort levels are another fact the console cannot write, so a
		// stored entry without them is a freeze from before the field existed.
		if len(model.EffortOptions) == 0 && len(builtin.EffortOptions) > 0 {
			model.EffortOptions = builtin.EffortOptions
			changed = true
		}
		if model.DefaultEffort == "" && builtin.DefaultEffort != "" {
			model.DefaultEffort = builtin.DefaultEffort
			changed = true
		}
		// Unlike the fields above, this one corrects a value rather than
		// filling a blank. See legacyContextLimits.
		if legacy, ok := legacyContextLimits[model.ID]; ok && model.ContextLimit == legacy.legacy {
			model.ContextLimit = legacy.current
			changed = true
		}
		// A plan requirement is a fact about the upstream rather than policy
		// the console can edit, so it is adopted unconditionally. An install
		// that froze the catalogue before H3 became plan-only would otherwise
		// keep routing free accounts at it — and pay for the refusal.
		if builtin.SubscriptionOnly && !model.SubscriptionOnly {
			model.SubscriptionOnly = true
			changed = true
		}
		// The billing note on the H3 entries is now wrong on every install that
		// froze the catalogue before the change. Rewrite it only while the
		// stored text is still the built-in's old wording, so an operator's own
		// edit is never overwritten.
		if legacy, ok := legacyModelDescriptions[model.ID]; ok && model.Description == legacy {
			model.Description = builtin.Description
			changed = true
		}
	}
	for _, builtin := range BuiltinModels() {
		if _, ok := known[builtin.ID]; ok {
			continue
		}
		models = append(models, builtin)
		known[builtin.ID] = struct{}{}
		changed = true
	}
	return models, changed
}

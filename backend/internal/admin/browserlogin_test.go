package admin

import (
	"testing"

	"minimax2api/internal/store"
)

func TestBrowserLoginTargetsCoverAgentAndCodeSites(t *testing.T) {
	cases := []struct {
		site, region, want string
	}{
		{browserSiteAgent, store.RegionGlobal, "https://agent.minimax.io"},
		{browserSiteAgent, store.RegionCN, "https://agent.minimaxi.com"},
		{browserSiteCode, store.RegionGlobal, "https://code.minimax.io"},
		{browserSiteCode, store.RegionCN, "https://code.minimax.cn"},
	}
	for _, tc := range cases {
		got, ok := browserLoginTarget(tc.site, tc.region)
		if !ok || got != tc.want {
			t.Errorf("browserLoginTarget(%q, %q) = %q, %v; want %q, true", tc.site, tc.region, got, ok, tc.want)
		}
	}
}

func TestNormalizeBrowserSiteDefaultsToAgentAndRejectsUnknown(t *testing.T) {
	if got := normalizeBrowserSite(""); got != browserSiteAgent {
		t.Errorf("empty site = %q, want default %q", got, browserSiteAgent)
	}
	if got := normalizeBrowserSite(" CODE "); got != browserSiteCode {
		t.Errorf("CODE site = %q, want %q", got, browserSiteCode)
	}
	if got := normalizeBrowserSite("desktop"); got != "" {
		t.Errorf("unknown site = %q, want rejection", got)
	}
}

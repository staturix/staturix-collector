package connectors

import (
	"math"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

// DiscoveredEstate holds live zero-PII production estate counts discovered from
// Active Directory (LDAPS) and/or Microsoft Entra ID during the current poll cycle.
type DiscoveredEstate struct {
	EndpointsActive30d int
	EndpointsTotal     int
	ServersActive30d   int
	PrivilegedAccounts int
}

// IsDirectoryConnector reports whether a connector is an inventory-only directory
// discovery source that runs first in each cycle to supply live in_scope_assets denominators.
func IsDirectoryConnector(name string) bool {
	return name == "active_directory" || name == "entra_id_directory"
}

// MergeEnvelope updates discovered estate denominators from a successful directory envelope.
// When both AD and Entra ID are enabled (hybrid estate), the larger non-zero count is kept
// per dimension so coverage is never overstated.
func (d *DiscoveredEstate) MergeEnvelope(env *schema.TelemetryEnvelope) {
	if env == nil || env.Outcome != schema.OutcomeSuccess || env.Metrics == nil {
		return
	}
	if v := int(math.Round(env.Metrics["endpoints_discovered_active_30d"])); v > d.EndpointsActive30d {
		d.EndpointsActive30d = v
	}
	if v := int(math.Round(env.Metrics["endpoints_discovered_total"])); v > d.EndpointsTotal {
		d.EndpointsTotal = v
	}
	if v := int(math.Round(env.Metrics["servers_discovered_active_30d"])); v > d.ServersActive30d {
		d.ServersActive30d = v
	}
	if v := int(math.Round(env.Metrics["privileged_accounts_discovered"])); v > d.PrivilegedAccounts {
		d.PrivilegedAccounts = v
	}
}

// ReconcileInScopeAssets returns an effective copy of ccfg with live directory-discovered
// in_scope_assets populated when ccfg.InScopeAssets == 0 (auto mode).
// Explicit manual overrides (ccfg.InScopeAssets > 0) are ALWAYS preserved untouched.
func ReconcileInScopeAssets(connectorName string, ccfg config.ConnectorConfig, discovered DiscoveredEstate) (config.ConnectorConfig, bool) {
	if ccfg.InScopeAssets > 0 {
		return ccfg, false
	}

	endpointCount := discovered.EndpointsActive30d
	if endpointCount <= 0 {
		endpointCount = discovered.EndpointsTotal
	}

	switch connectorName {
	case "crowdstrike_falcon", "forcepoint_dlp", "tenable_exposure":
		if endpointCount > 0 {
			ccfg.InScopeAssets = endpointCount
			return ccfg, true
		}
	case "cyberark_pvwa":
		if discovered.PrivilegedAccounts > 0 {
			ccfg.InScopeAssets = discovered.PrivilegedAccounts
			return ccfg, true
		}
	}
	return ccfg, false
}

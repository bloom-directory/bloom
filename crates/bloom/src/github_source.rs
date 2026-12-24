use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use anyhow::{Context, Result, anyhow, bail};
use bloom_daemon::Daemon;
use bloom_petals::meta::PetalSourceProvenance;
use bloom_petals::package::{
    PetalConsentSummary, PreparedPetalPackage, RouteIndex, petal_consent_summary,
};
use bloom_proto::HomeDir;
use flate2::read::GzDecoder;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

const TRUSTED_GITHUB_OWNER: &str = "bloom-directory";
// Retain a bounded diagnostic tail for reconciliation after streamed output.
const SOURCE_BUILD_STREAM_LIMIT: usize = 256 * 1024;
const NEAR_INTENTS_RELEASE_COMMIT: &str = "5807812e6e71dbf12f24690bbdae23da0e76dfc4";
const ENSO_RELEASE_COMMIT: &str = "7b4039f7943011d6af7adfc5c8ac151ddcf88392";

/// Canonical defaults for every Bloom home, independent of persisted config.
pub(crate) const DEFAULT_PETALS: &[&str] = &[
    "polymarket",
    "hyperliquid",
    "enso",
    "near-intents",
    "feedback",
    "safe",
    "pendle",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PreinstalledPetal {
    pub name: &'static str,
    pub repository: &'static str,
    pub commit: &'static str,
    pub release_tag: &'static str,
    pub archive: &'static str,
    pub expected_hash: Option<&'static str>,
    pub archive_sha256: &'static str,
    pub tooling_commit: &'static str,
    pub petal_abi: &'static str,
    pub default_eligible: bool,
    pub lineage_id: Option<&'static str>,
    pub release_sequence: u64,
    pub predecessor_package_hashes: &'static [&'static str],
    pub authority_routes: &'static [PetalAuthorityRoute],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PetalAuthorityRoute {
    pub route_id: &'static str,
    pub operation_classes: &'static [&'static str],
}

const SAFE_V0_1_0_AUTHORITY_ROUTES: &[PetalAuthorityRoute] = &[PetalAuthorityRoute {
    route_id: "r000020",
    operation_classes: &["safe.transaction.confirm"],
}];

/// v0.1.1 adds `propose.json` (r000025), which signs delegate proposals under
/// the same operation class as owner confirmations (r000020).
const SAFE_AUTHORITY_ROUTES: &[PetalAuthorityRoute] = &[
    PetalAuthorityRoute {
        route_id: "r000020",
        operation_classes: &["safe.transaction.confirm"],
    },
    PetalAuthorityRoute {
        route_id: "r000025",
        operation_classes: &["safe.transaction.confirm"],
    },
];

const BASELINE_POLYMARKET_AUTHORITY_ROUTES: &[PetalAuthorityRoute] = &[
    PetalAuthorityRoute {
        route_id: "r000036",
        operation_classes: &["polymarket.onboard"],
    },
    PetalAuthorityRoute {
        route_id: "r000050",
        operation_classes: &["polymarket.relayer_batch"],
    },
    PetalAuthorityRoute {
        route_id: "r000058",
        operation_classes: &["polymarket.relayer_batch"],
    },
    PetalAuthorityRoute {
        route_id: "r000077",
        operation_classes: &["polymarket.order.poly1271"],
    },
    PetalAuthorityRoute {
        route_id: "r000094",
        operation_classes: &["polymarket.relayer_batch"],
    },
];

const BASELINE_HYPERLIQUID_AUTHORITY_ROUTES: &[PetalAuthorityRoute] = &[
    PetalAuthorityRoute {
        route_id: "r000008",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000009",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000010",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000013",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000019",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000023",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000025",
        operation_classes: &["hyperliquid.approve_agent", "hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000035",
        operation_classes: &["hyperliquid.cancel"],
    },
    PetalAuthorityRoute {
        route_id: "r000036",
        operation_classes: &["hyperliquid.cancel_by_cloid"],
    },
    PetalAuthorityRoute {
        route_id: "r000038",
        operation_classes: &["hyperliquid.order"],
    },
    PetalAuthorityRoute {
        route_id: "r000040",
        operation_classes: &["hyperliquid.schedule_cancel"],
    },
    PetalAuthorityRoute {
        route_id: "r000041",
        operation_classes: &["hyperliquid.usd_send"],
    },
    PetalAuthorityRoute {
        route_id: "r000042",
        operation_classes: &["hyperliquid.update_leverage"],
    },
    PetalAuthorityRoute {
        route_id: "r000043",
        operation_classes: &["hyperliquid.usd_class_transfer"],
    },
    PetalAuthorityRoute {
        route_id: "r000044",
        operation_classes: &["hyperliquid.usd_send"],
    },
    PetalAuthorityRoute {
        route_id: "r000045",
        operation_classes: &["hyperliquid.withdraw"],
    },
];

// Keep baseline declarations when successor pins change so the executing
// daemon can still verify the outgoing release until activation completes.
// Polymarket v0.1.6 and its v0.1.8 patch release share one route layout.
const POLYMARKET_V0_1_6_AUTHORITY_ROUTES: &[PetalAuthorityRoute] = &[
    PetalAuthorityRoute {
        route_id: "r000042",
        operation_classes: &["polymarket.onboard"],
    },
    PetalAuthorityRoute {
        route_id: "r000058",
        operation_classes: &["polymarket.relayer_batch"],
    },
    PetalAuthorityRoute {
        route_id: "r000067",
        operation_classes: &["polymarket.relayer_batch"],
    },
    PetalAuthorityRoute {
        route_id: "r000088",
        operation_classes: &["polymarket.order.poly1271"],
    },
    PetalAuthorityRoute {
        route_id: "r000106",
        operation_classes: &["polymarket.relayer_batch"],
    },
];
// Polymarket v0.2.0 and v0.2.1 share one route layout.
const POLYMARKET_V0_2_0_AUTHORITY_ROUTES: &[PetalAuthorityRoute] = &[
    PetalAuthorityRoute {
        route_id: "r000042",
        operation_classes: &["polymarket.clob_auth.v1"],
    },
    PetalAuthorityRoute {
        route_id: "r000043",
        operation_classes: &["polymarket.onboard"],
    },
    PetalAuthorityRoute {
        route_id: "r000059",
        operation_classes: &["polymarket.relayer_batch"],
    },
    PetalAuthorityRoute {
        route_id: "r000068",
        operation_classes: &["polymarket.relayer_batch"],
    },
    PetalAuthorityRoute {
        route_id: "r000089",
        operation_classes: &["polymarket.order.poly1271"],
    },
    PetalAuthorityRoute {
        route_id: "r000107",
        operation_classes: &["polymarket.relayer_batch"],
    },
];
// v0.2.2 removed `settings/enso-api-key`, so the later routes moved down one.
const POLYMARKET_AUTHORITY_ROUTES: &[PetalAuthorityRoute] = &[
    PetalAuthorityRoute {
        route_id: "r000042",
        operation_classes: &["polymarket.clob_auth.v1"],
    },
    PetalAuthorityRoute {
        route_id: "r000043",
        operation_classes: &["polymarket.onboard"],
    },
    PetalAuthorityRoute {
        route_id: "r000059",
        operation_classes: &["polymarket.relayer_batch"],
    },
    PetalAuthorityRoute {
        route_id: "r000068",
        operation_classes: &["polymarket.relayer_batch"],
    },
    PetalAuthorityRoute {
        route_id: "r000088",
        operation_classes: &["polymarket.order.poly1271"],
    },
    PetalAuthorityRoute {
        route_id: "r000106",
        operation_classes: &["polymarket.relayer_batch"],
    },
];
const HYPERLIQUID_V0_1_7_AUTHORITY_ROUTES: &[PetalAuthorityRoute] = &[
    PetalAuthorityRoute {
        route_id: "r000008",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000009",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000010",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000013",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000019",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000023",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000025",
        operation_classes: &["hyperliquid.agent_action", "hyperliquid.approve_agent"],
    },
    PetalAuthorityRoute {
        route_id: "r000036",
        operation_classes: &["hyperliquid.cancel"],
    },
    PetalAuthorityRoute {
        route_id: "r000037",
        operation_classes: &["hyperliquid.cancel_by_cloid"],
    },
    PetalAuthorityRoute {
        route_id: "r000039",
        operation_classes: &["hyperliquid.order"],
    },
    PetalAuthorityRoute {
        route_id: "r000041",
        operation_classes: &["hyperliquid.schedule_cancel"],
    },
    PetalAuthorityRoute {
        route_id: "r000042",
        operation_classes: &["hyperliquid.usd_send"],
    },
    PetalAuthorityRoute {
        route_id: "r000043",
        operation_classes: &["hyperliquid.update_leverage"],
    },
    PetalAuthorityRoute {
        route_id: "r000044",
        operation_classes: &["hyperliquid.usd_class_transfer"],
    },
    PetalAuthorityRoute {
        route_id: "r000045",
        operation_classes: &["hyperliquid.usd_send"],
    },
    PetalAuthorityRoute {
        route_id: "r000046",
        operation_classes: &["hyperliquid.withdraw"],
    },
];
const HYPERLIQUID_V0_1_10_AUTHORITY_ROUTES: &[PetalAuthorityRoute] = &[
    PetalAuthorityRoute {
        route_id: "r000008",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000009",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000010",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000013",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000019",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000022",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000024",
        operation_classes: &["hyperliquid.agent_action", "hyperliquid.approve_agent"],
    },
    PetalAuthorityRoute {
        route_id: "r000035",
        operation_classes: &["hyperliquid.cancel"],
    },
    PetalAuthorityRoute {
        route_id: "r000036",
        operation_classes: &["hyperliquid.cancel_by_cloid"],
    },
    PetalAuthorityRoute {
        route_id: "r000038",
        operation_classes: &["hyperliquid.order"],
    },
    PetalAuthorityRoute {
        route_id: "r000040",
        operation_classes: &["hyperliquid.schedule_cancel"],
    },
    PetalAuthorityRoute {
        route_id: "r000041",
        operation_classes: &["hyperliquid.usd_send"],
    },
    PetalAuthorityRoute {
        route_id: "r000042",
        operation_classes: &["hyperliquid.update_leverage"],
    },
    PetalAuthorityRoute {
        route_id: "r000043",
        operation_classes: &["hyperliquid.usd_class_transfer"],
    },
    PetalAuthorityRoute {
        route_id: "r000044",
        operation_classes: &["hyperliquid.usd_send"],
    },
    PetalAuthorityRoute {
        route_id: "r000045",
        operation_classes: &["hyperliquid.withdraw"],
    },
];
// v0.1.12 added `approve_builder_fee.json` and `builder_order.json`, shifting
// later exchange routes by two, and exposed `set_abstraction.json`.
const HYPERLIQUID_AUTHORITY_ROUTES: &[PetalAuthorityRoute] = &[
    PetalAuthorityRoute {
        route_id: "r000008",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000009",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000010",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000013",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000019",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000022",
        operation_classes: &["hyperliquid.agent_action"],
    },
    PetalAuthorityRoute {
        route_id: "r000024",
        operation_classes: &["hyperliquid.agent_action", "hyperliquid.approve_agent"],
    },
    PetalAuthorityRoute {
        route_id: "r000035",
        operation_classes: &["hyperliquid.approve_builder_fee"],
    },
    PetalAuthorityRoute {
        route_id: "r000036",
        operation_classes: &["hyperliquid.builder_order"],
    },
    PetalAuthorityRoute {
        route_id: "r000037",
        operation_classes: &["hyperliquid.cancel"],
    },
    PetalAuthorityRoute {
        route_id: "r000038",
        operation_classes: &["hyperliquid.cancel_by_cloid"],
    },
    PetalAuthorityRoute {
        route_id: "r000040",
        operation_classes: &["hyperliquid.order"],
    },
    PetalAuthorityRoute {
        route_id: "r000042",
        operation_classes: &["hyperliquid.schedule_cancel"],
    },
    PetalAuthorityRoute {
        route_id: "r000043",
        operation_classes: &["hyperliquid.usd_send"],
    },
    PetalAuthorityRoute {
        route_id: "r000044",
        operation_classes: &["hyperliquid.set_abstraction"],
    },
    PetalAuthorityRoute {
        route_id: "r000045",
        operation_classes: &["hyperliquid.update_leverage"],
    },
    PetalAuthorityRoute {
        route_id: "r000046",
        operation_classes: &["hyperliquid.usd_class_transfer"],
    },
    PetalAuthorityRoute {
        route_id: "r000047",
        operation_classes: &["hyperliquid.usd_send"],
    },
    PetalAuthorityRoute {
        route_id: "r000048",
        operation_classes: &["hyperliquid.withdraw"],
    },
];

/// A release a pinned Petal may replace. Each install writes the catalog
/// afresh, so every predecessor a pin lists needs a row here: otherwise an
/// upgrade from that release fails before activation.
pub(crate) struct ReleaseLineagePredecessor {
    pub hash: &'static str,
    pub release_sequence: u64,
    pub predecessor_package_hashes: &'static [&'static str],
    pub authority_routes: &'static [PetalAuthorityRoute],
}

const fn baseline(
    hash: &'static str,
    authority_routes: &'static [PetalAuthorityRoute],
) -> ReleaseLineagePredecessor {
    ReleaseLineagePredecessor {
        hash,
        release_sequence: 1,
        predecessor_package_hashes: &[],
        authority_routes,
    }
}

/// Past releases of a bundled Petal, baseline (sequence 1) first.
pub(crate) fn release_lineage_predecessors(name: &str) -> &'static [ReleaseLineagePredecessor] {
    const POLYMARKET: &[ReleaseLineagePredecessor] = &[
        baseline(
            "5df5a1377dc4d70c71e47ffe6827e691e1f5868543b752dc8d19a500284e5fa6",
            BASELINE_POLYMARKET_AUTHORITY_ROUTES,
        ),
        // v0.1.6, pinned by Bloom v0.4.0.
        ReleaseLineagePredecessor {
            hash: "0f365cd7f613129f73ce66fb07256c8a42c4e70abbb77721804dbd6df85b96b5",
            release_sequence: 2,
            predecessor_package_hashes: &[
                "5df5a1377dc4d70c71e47ffe6827e691e1f5868543b752dc8d19a500284e5fa6",
            ],
            authority_routes: POLYMARKET_V0_1_6_AUTHORITY_ROUTES,
        },
        // v0.1.8, the protocol-1.7 patch release pinned by Bloom v0.4.1.
        ReleaseLineagePredecessor {
            hash: "6eb2065e8558f3761399fcb0516731a600fdb0b49974c8ed0808abd38fde7db4",
            release_sequence: 3,
            predecessor_package_hashes: &[
                "5df5a1377dc4d70c71e47ffe6827e691e1f5868543b752dc8d19a500284e5fa6",
                "0f365cd7f613129f73ce66fb07256c8a42c4e70abbb77721804dbd6df85b96b5",
            ],
            authority_routes: POLYMARKET_V0_1_6_AUTHORITY_ROUTES,
        },
        // v0.2.0, pinned on master during v0.5.0 development.
        ReleaseLineagePredecessor {
            hash: "17a50dda0894b7b7e5757033806f8ec31523575438419ea1330b731a2c6c5d14",
            release_sequence: 4,
            predecessor_package_hashes: &[
                "5df5a1377dc4d70c71e47ffe6827e691e1f5868543b752dc8d19a500284e5fa6",
                "0f365cd7f613129f73ce66fb07256c8a42c4e70abbb77721804dbd6df85b96b5",
                "6eb2065e8558f3761399fcb0516731a600fdb0b49974c8ed0808abd38fde7db4",
            ],
            authority_routes: POLYMARKET_V0_2_0_AUTHORITY_ROUTES,
        },
        // v0.2.1, pinned by Bloom v0.5.0 and v0.5.1.
        ReleaseLineagePredecessor {
            hash: "036cce365ff7cfe5c3e35754fc4c15097576c6251eb2277b890cdae673b234fd",
            release_sequence: 5,
            predecessor_package_hashes: &[
                "5df5a1377dc4d70c71e47ffe6827e691e1f5868543b752dc8d19a500284e5fa6",
                "0f365cd7f613129f73ce66fb07256c8a42c4e70abbb77721804dbd6df85b96b5",
                "6eb2065e8558f3761399fcb0516731a600fdb0b49974c8ed0808abd38fde7db4",
                "17a50dda0894b7b7e5757033806f8ec31523575438419ea1330b731a2c6c5d14",
            ],
            authority_routes: POLYMARKET_V0_2_0_AUTHORITY_ROUTES,
        },
        // v0.2.2, pinned by Bloom v0.5.2.
        ReleaseLineagePredecessor {
            hash: "63ce21a8e91d06f9d35cc09164d39702f83b0d15860fd6e6ed8f661ce90f5b19",
            release_sequence: 6,
            predecessor_package_hashes: &[
                "5df5a1377dc4d70c71e47ffe6827e691e1f5868543b752dc8d19a500284e5fa6",
                "0f365cd7f613129f73ce66fb07256c8a42c4e70abbb77721804dbd6df85b96b5",
                "6eb2065e8558f3761399fcb0516731a600fdb0b49974c8ed0808abd38fde7db4",
                "17a50dda0894b7b7e5757033806f8ec31523575438419ea1330b731a2c6c5d14",
                "036cce365ff7cfe5c3e35754fc4c15097576c6251eb2277b890cdae673b234fd",
            ],
            authority_routes: POLYMARKET_AUTHORITY_ROUTES,
        },
    ];
    const HYPERLIQUID: &[ReleaseLineagePredecessor] = &[
        baseline(
            "b29c7afb88ec9d2df774b18dad2699ec169100eeeedbcefca02ea0cc3712a188",
            BASELINE_HYPERLIQUID_AUTHORITY_ROUTES,
        ),
        // v0.1.7, pinned by Bloom v0.4.0 and v0.4.1.
        ReleaseLineagePredecessor {
            hash: "07fdcc9841c88de8fe1d0b4526bc01deac004c1c7dec202e2c8d7443300f22af",
            release_sequence: 2,
            predecessor_package_hashes: &[
                "b29c7afb88ec9d2df774b18dad2699ec169100eeeedbcefca02ea0cc3712a188",
            ],
            authority_routes: HYPERLIQUID_V0_1_7_AUTHORITY_ROUTES,
        },
        // v0.1.9, pinned on master during v0.5.0 development.
        ReleaseLineagePredecessor {
            hash: "d811c181c7ec469026335c9265d7019a520d8d9d882b302064278cf1138d2db2",
            release_sequence: 3,
            predecessor_package_hashes: &[
                "b29c7afb88ec9d2df774b18dad2699ec169100eeeedbcefca02ea0cc3712a188",
                "07fdcc9841c88de8fe1d0b4526bc01deac004c1c7dec202e2c8d7443300f22af",
            ],
            authority_routes: HYPERLIQUID_V0_1_10_AUTHORITY_ROUTES,
        },
        // v0.1.10, pinned by Bloom v0.5.2.
        ReleaseLineagePredecessor {
            hash: "05fa377aa2b2df95a87a21ba58733e95b145d3f10c6a297ebcf969dfc5f8e08b",
            release_sequence: 4,
            predecessor_package_hashes: &[
                "b29c7afb88ec9d2df774b18dad2699ec169100eeeedbcefca02ea0cc3712a188",
                "07fdcc9841c88de8fe1d0b4526bc01deac004c1c7dec202e2c8d7443300f22af",
                "d811c181c7ec469026335c9265d7019a520d8d9d882b302064278cf1138d2db2",
            ],
            authority_routes: HYPERLIQUID_V0_1_10_AUTHORITY_ROUTES,
        },
        // v0.1.11.
        ReleaseLineagePredecessor {
            hash: "abf0e71e8d0daea67b61b754184888a8e93becd35ed4a62e00fd3518320cbd09",
            release_sequence: 5,
            predecessor_package_hashes: &[
                "b29c7afb88ec9d2df774b18dad2699ec169100eeeedbcefca02ea0cc3712a188",
                "07fdcc9841c88de8fe1d0b4526bc01deac004c1c7dec202e2c8d7443300f22af",
                "d811c181c7ec469026335c9265d7019a520d8d9d882b302064278cf1138d2db2",
                "05fa377aa2b2df95a87a21ba58733e95b145d3f10c6a297ebcf969dfc5f8e08b",
            ],
            authority_routes: HYPERLIQUID_V0_1_10_AUTHORITY_ROUTES,
        },
        // v0.1.12.
        ReleaseLineagePredecessor {
            hash: "16c99e7d7973d94e7de918cbcb3e382d928e044aef43673df6df50848560cf8a",
            release_sequence: 6,
            predecessor_package_hashes: &[
                "b29c7afb88ec9d2df774b18dad2699ec169100eeeedbcefca02ea0cc3712a188",
                "07fdcc9841c88de8fe1d0b4526bc01deac004c1c7dec202e2c8d7443300f22af",
                "d811c181c7ec469026335c9265d7019a520d8d9d882b302064278cf1138d2db2",
                "05fa377aa2b2df95a87a21ba58733e95b145d3f10c6a297ebcf969dfc5f8e08b",
                "abf0e71e8d0daea67b61b754184888a8e93becd35ed4a62e00fd3518320cbd09",
            ],
            authority_routes: HYPERLIQUID_AUTHORITY_ROUTES,
        },
    ];
    const ENSO: &[ReleaseLineagePredecessor] = &[
        baseline(
            "97650f327691f01bc4591cde25253d1e20010643e700674cc9759cd1366876b9",
            &[],
        ),
        // v0.1.6, pinned by Bloom v0.4.0 and v0.4.1.
        ReleaseLineagePredecessor {
            hash: "e6ffbfdc96c5fa9b5fe5b62dc0c373b2522fb31d216a5a33ea2e1dab21c082a0",
            release_sequence: 2,
            predecessor_package_hashes: &[
                "97650f327691f01bc4591cde25253d1e20010643e700674cc9759cd1366876b9",
            ],
            authority_routes: &[],
        },
    ];
    const NEAR_INTENTS: &[ReleaseLineagePredecessor] = &[
        baseline(
            "ac2ccab59f36ee863843f92aaf0c975c00dbf32b246df5ccbb79757093785921",
            &[],
        ),
        ReleaseLineagePredecessor {
            hash: "a498727c1e9ba6f4385ca7514c2ef59236b6234b234b6e1920cb21358ea3b057",
            release_sequence: 2,
            predecessor_package_hashes: &[
                "ac2ccab59f36ee863843f92aaf0c975c00dbf32b246df5ccbb79757093785921",
            ],
            authority_routes: &[],
        },
        ReleaseLineagePredecessor {
            hash: "80f26b1b6c4eda85f2870e2baac9f6366f1f35e861ebb855bf234550e591ad21",
            release_sequence: 3,
            predecessor_package_hashes: &[
                "ac2ccab59f36ee863843f92aaf0c975c00dbf32b246df5ccbb79757093785921",
                "a498727c1e9ba6f4385ca7514c2ef59236b6234b234b6e1920cb21358ea3b057",
            ],
            authority_routes: &[],
        },
    ];
    const FEEDBACK: &[ReleaseLineagePredecessor] = &[baseline(
        "5f26e7bbf7f507cfcf4c13645cf9f4f0c903d769c201e3e9d1f5c914b14fa2a3",
        &[],
    )];
    const SAFE: &[ReleaseLineagePredecessor] = &[baseline(
        "578ad00feced6178caf565e6cc6c8b66ec7a9886b2bf457864cc81fc881666f3",
        SAFE_V0_1_0_AUTHORITY_ROUTES,
    )];
    const PENDLE: &[ReleaseLineagePredecessor] = &[baseline(
        "17848b8267d369f28156f1b6820eed5185bbf226346630312a4417b241ab8a8d",
        &[],
    )];
    const TOLLY: &[ReleaseLineagePredecessor] = &[baseline(
        "f50f9f6f55eca103c11ed40d424311c6e5863ff5046231f57f58822d1aac6709",
        &[],
    )];
    match name {
        "polymarket" => POLYMARKET,
        "hyperliquid" => HYPERLIQUID,
        "enso" => ENSO,
        "near-intents" => NEAR_INTENTS,
        "feedback" => FEEDBACK,
        "safe" => SAFE,
        "pendle" => PENDLE,
        "tolly" => TOLLY,
        _ => &[],
    }
}

const PREINSTALLED_POLYMARKET: PreinstalledPetal = PreinstalledPetal {
    name: "polymarket",
    repository: "https://github.com/bloom-directory/bloom-petal-polymarket",
    commit: "2344a030575bec406fecac81145424d9b34d4671",
    release_tag: "v0.2.3",
    archive: "polymarket-v0.2.3.petal.tar.gz",
    expected_hash: Some("3e7ab28e1516d2cde95678231c3440f66df4bcffb53a2bb2ad6f514ad402cf56"),
    archive_sha256: "426c5fe5e29b6aa0e23ea2f7b1ca4bbb4a1c02f2f0b1932605ebad009b82f17f",
    tooling_commit: "4fefa736df67fa1ee51aeaa0c749d2f11414257d",
    petal_abi: "bloom.petal-host/payload-signing-v1",
    default_eligible: true,
    lineage_id: Some("pln1_6etojfshqyk6bzm257kzv7noj3perfz4siioiuhj74xosznyzhka"),
    release_sequence: 7,
    predecessor_package_hashes: &[
        "5df5a1377dc4d70c71e47ffe6827e691e1f5868543b752dc8d19a500284e5fa6",
        "0f365cd7f613129f73ce66fb07256c8a42c4e70abbb77721804dbd6df85b96b5",
        "6eb2065e8558f3761399fcb0516731a600fdb0b49974c8ed0808abd38fde7db4",
        "17a50dda0894b7b7e5757033806f8ec31523575438419ea1330b731a2c6c5d14",
        "036cce365ff7cfe5c3e35754fc4c15097576c6251eb2277b890cdae673b234fd",
        "63ce21a8e91d06f9d35cc09164d39702f83b0d15860fd6e6ed8f661ce90f5b19",
    ],
    authority_routes: POLYMARKET_AUTHORITY_ROUTES,
};

const PREINSTALLED_HYPERLIQUID: PreinstalledPetal = PreinstalledPetal {
    name: "hyperliquid",
    repository: "https://github.com/bloom-directory/bloom-petal-hyperliquid",
    commit: "1952ef7d3028276e40de1fe2a12b650cfebf9cdb",
    release_tag: "v0.1.13",
    archive: "hyperliquid-v0.1.13.petal.tar.gz",
    expected_hash: Some("0c7c20dac25a3b88bd3445c1274042c952d7d2d126e42c7caa2d9ed3cd555bd4"),
    archive_sha256: "25ba54d0896401abb261677c568aca7e0349b5fcde1950a21b3168882f9aa734",
    tooling_commit: "2beed2ff344ce2b0c112e07096027e1ae0404007",
    petal_abi: "bloom.petal-host/payload-signing-v1",
    default_eligible: true,
    lineage_id: Some("pln1_gyksmg4h5sqeu4pic5cg5xuwhhh3pokli3vc62btxjvi3lkwaykq"),
    release_sequence: 7,
    predecessor_package_hashes: &[
        "b29c7afb88ec9d2df774b18dad2699ec169100eeeedbcefca02ea0cc3712a188",
        "07fdcc9841c88de8fe1d0b4526bc01deac004c1c7dec202e2c8d7443300f22af",
        "d811c181c7ec469026335c9265d7019a520d8d9d882b302064278cf1138d2db2",
        "05fa377aa2b2df95a87a21ba58733e95b145d3f10c6a297ebcf969dfc5f8e08b",
        "abf0e71e8d0daea67b61b754184888a8e93becd35ed4a62e00fd3518320cbd09",
        "16c99e7d7973d94e7de918cbcb3e382d928e044aef43673df6df50848560cf8a",
    ],
    authority_routes: HYPERLIQUID_AUTHORITY_ROUTES,
};

const PREINSTALLED_NEAR_INTENTS: PreinstalledPetal = PreinstalledPetal {
    name: "near-intents",
    repository: "https://github.com/bloom-directory/bloom-petal-near",
    commit: NEAR_INTENTS_RELEASE_COMMIT,
    release_tag: "v0.1.6",
    archive: "near-intents-v0.1.6.petal.tar.gz",
    expected_hash: Some("2d3bb36060784dc6452fccfde3ada2ed0d413814cc8380422f4142114e48a065"),
    archive_sha256: "809daa030ccc7770c9a9918f91100595659623dbb2b60aebb352257727c30f58",
    tooling_commit: "2beed2ff344ce2b0c112e07096027e1ae0404007",
    petal_abi: "bloom.petal-host/triad-compatible-nonauthority-v1",
    default_eligible: true,
    lineage_id: None,
    release_sequence: 4,
    predecessor_package_hashes: &[
        "ac2ccab59f36ee863843f92aaf0c975c00dbf32b246df5ccbb79757093785921",
        "a498727c1e9ba6f4385ca7514c2ef59236b6234b234b6e1920cb21358ea3b057",
        "80f26b1b6c4eda85f2870e2baac9f6366f1f35e861ebb855bf234550e591ad21",
    ],
    authority_routes: &[],
};

const PREINSTALLED_FEEDBACK: PreinstalledPetal = PreinstalledPetal {
    name: "feedback",
    repository: "https://github.com/bloom-directory/bloom-petal-feedback",
    commit: "b6aa2b64598a3cc7172e8136b34e3edddcddf2d4",
    release_tag: "v0.1.0",
    archive: "feedback-v0.1.0.petal.tar.gz",
    expected_hash: Some("5f26e7bbf7f507cfcf4c13645cf9f4f0c903d769c201e3e9d1f5c914b14fa2a3"),
    archive_sha256: "6129e14894868d12c06bd2549fd1eeecf36e1ee353a55bc139e011253347cb39",
    tooling_commit: "2beed2ff344ce2b0c112e07096027e1ae0404007",
    petal_abi: "bloom.petal-host/triad-compatible-nonauthority-v1",
    default_eligible: true,
    lineage_id: None,
    release_sequence: 1,
    predecessor_package_hashes: &[],
    authority_routes: &[],
};

const PREINSTALLED_SAFE: PreinstalledPetal = PreinstalledPetal {
    name: "safe",
    repository: "https://github.com/bloom-directory/bloom-petal-safe",
    commit: "3e374c423da333367118d053b14af1e2e94eb754",
    release_tag: "v0.1.1",
    archive: "safe-v0.1.1.petal.tar.gz",
    expected_hash: Some("19a27836a9ab80d72238626acd9649a17684dcb058ddf34fb8a574dfd47c377d"),
    archive_sha256: "e53b2bb35904b654a0c89c0d7d481fc10fd7d5caec723418f1ce8028f45a2240",
    tooling_commit: "2beed2ff344ce2b0c112e07096027e1ae0404007",
    petal_abi: "bloom.petal-host/payload-signing-v1",
    default_eligible: true,
    lineage_id: None,
    release_sequence: 2,
    predecessor_package_hashes: &[
        "578ad00feced6178caf565e6cc6c8b66ec7a9886b2bf457864cc81fc881666f3",
    ],
    authority_routes: SAFE_AUTHORITY_ROUTES,
};

const PREINSTALLED_PENDLE: PreinstalledPetal = PreinstalledPetal {
    name: "pendle",
    repository: "https://github.com/bloom-directory/bloom-petal-pendle",
    commit: "56840b76070d09e7d225f4486c8b2b1df2a24e2f",
    release_tag: "v0.1.0",
    archive: "pendle-v0.1.0.petal.tar.gz",
    expected_hash: Some("17848b8267d369f28156f1b6820eed5185bbf226346630312a4417b241ab8a8d"),
    archive_sha256: "4951861f73a92b9dd3a02baa1920171f1377a66b3128e65cca7d957aeb87fbac",
    tooling_commit: "7dd2722db5de305dd63ca4ed03591f3ab82fa40b",
    petal_abi: "bloom.petal-host/triad-compatible-nonauthority-v1",
    default_eligible: true,
    lineage_id: None,
    release_sequence: 1,
    predecessor_package_hashes: &[],
    authority_routes: &[],
};

const PREINSTALLED_ENSO: PreinstalledPetal = PreinstalledPetal {
    name: "enso",
    repository: "https://github.com/bloom-directory/bloom-petal-enso",
    commit: ENSO_RELEASE_COMMIT,
    release_tag: "v0.1.7",
    archive: "enso-v0.1.7.petal.tar.gz",
    expected_hash: Some("14d25e95d7fdede23320e0a17e786bb16d530547ecb67e73d0f4bbc974964b20"),
    archive_sha256: "eee216baf4b5215dfe42d28b7b09e70bccac824f17d901260fe9a4335b89cfef",
    tooling_commit: "2beed2ff344ce2b0c112e07096027e1ae0404007",
    petal_abi: "bloom.petal-host/triad-compatible-nonauthority-v1",
    default_eligible: true,
    lineage_id: None,
    release_sequence: 3,
    predecessor_package_hashes: &[
        "97650f327691f01bc4591cde25253d1e20010643e700674cc9759cd1366876b9",
        "e6ffbfdc96c5fa9b5fe5b62dc0c373b2522fb31d216a5a33ea2e1dab21c082a0",
    ],
    authority_routes: &[],
};

const PREINSTALLED_GASLESS: PreinstalledPetal = PreinstalledPetal {
    name: "gasless",
    repository: "https://github.com/bloom-directory/bloom-petal-gasless",
    commit: "73ccf05b4f10d7993fbc8fa453e8f91987564aab",
    release_tag: "v0.1.1",
    archive: "gasless-v0.1.1.petal.tar.gz",
    expected_hash: Some("26c75bd577e6c24c648dd99bd86c124ff602d9134bd5825649b5906851d2724a"),
    archive_sha256: "df16e4e793be1767fcbeaac4333545ec887f0e95801ce1ac6ec3d3db2f3d75c8",
    tooling_commit: "b9fc22d6d8211bc41304b38b1ef8b5269c8035bd",
    petal_abi: "bloom.petal-host/legacy-hash-signing-v1",
    default_eligible: false,
    lineage_id: None,
    release_sequence: 0,
    predecessor_package_hashes: &[],
    authority_routes: &[],
};

const PREINSTALLED_PRIVACY_POOLS: PreinstalledPetal = PreinstalledPetal {
    name: "privacy-pools",
    repository: "https://github.com/bloom-directory/bloom-petal-privacy-pools",
    commit: "ae01a7d398416af4fa38a985b684ac973e128208",
    release_tag: "v0.1.2",
    archive: "privacy-pools-v0.1.2.petal.tar.gz",
    expected_hash: Some("f86cf4fac3dcd5dc86fa6d60daadeb2377b7d3a655774f64a109a7f5aca446b4"),
    archive_sha256: "997e946b1e81481ed496d416111d144fb48ab6f44f513b4721363a9507e92df1",
    tooling_commit: "b9fc22d6d8211bc41304b38b1ef8b5269c8035bd",
    petal_abi: "bloom.petal-host/pre-triad-v1",
    default_eligible: false,
    lineage_id: None,
    release_sequence: 0,
    predecessor_package_hashes: &[],
    authority_routes: &[],
};

const PREINSTALLED_VENICE_X402: PreinstalledPetal = PreinstalledPetal {
    name: "venice-x402",
    repository: "https://github.com/bloom-directory/bloom-petal-venice-x402",
    commit: "f8d6a1b287397b2c66fa11ca777fe2b762640964",
    release_tag: "v0.1.0",
    archive: "venice-x402-v0.1.0.petal.tar.gz",
    expected_hash: Some("473df7e6a3f948480684d4485f07836918f0e36042d1b2105dc82fdb0370bf18"),
    archive_sha256: "d2901177b345dba3c7819406f9decb9ed0d167ca7b1f4c7b2895cf39729922be",
    tooling_commit: "6489cb85e7a0f8804fa3dd712c52c37e732ddcea",
    petal_abi: "bloom.petal-host/legacy-hash-signing-v1",
    default_eligible: false,
    lineage_id: None,
    release_sequence: 0,
    predecessor_package_hashes: &[],
    authority_routes: &[],
};

const PREINSTALLED_TOLLY: PreinstalledPetal = PreinstalledPetal {
    name: "tolly",
    repository: "https://github.com/TollyLabs/bloom-petal-tolly",
    commit: "652a88cccfeb8767c76b3fc2305107e4bbac53a7",
    release_tag: "v0.2.0",
    archive: "tolly-v0.2.0.petal.tar.gz",
    expected_hash: Some("f50f9f6f55eca103c11ed40d424311c6e5863ff5046231f57f58822d1aac6709"),
    archive_sha256: "3a2407e3b9b519ce2be98bfb6f447cd6a6c84607c75c90308af506d3c2237d51",
    tooling_commit: "73c5b06a77599368fbc79fb7947a629b5b4c630e",
    petal_abi: "bloom.petal-host/triad-compatible-nonauthority-v1",
    default_eligible: false,
    lineage_id: None,
    release_sequence: 1,
    predecessor_package_hashes: &[],
    authority_routes: &[],
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GitHubRepo {
    pub owner: String,
    pub repo: String,
    pub canonical_url: String,
    pub clone_url: String,
}

#[derive(Debug)]
pub(crate) struct GitHubInstallOutput {
    pub result: bloom_petals::store::InstallResult,
    pub meta: bloom_petals::meta::PetalMeta,
    pub index: RouteIndex,
    pub consent: PetalConsentSummary,
    pub provenance: PetalSourceProvenance,
    pub progress: Vec<String>,
    pub build_stdout: Vec<u8>,
    pub build_stderr: Vec<u8>,
    pub completion_progress: Vec<String>,
}

struct SourceBuildOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

#[derive(Clone, Debug)]
struct SourceBuildFailure {
    message: String,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl std::fmt::Display for SourceBuildFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}\nstdout:\n{}\nstderr:\n{}",
            self.message,
            String::from_utf8_lossy(&self.stdout),
            String::from_utf8_lossy(&self.stderr)
        )
    }
}

impl std::error::Error for SourceBuildFailure {}

#[derive(Debug)]
pub(crate) struct GitHubSourceInstallFailure {
    pub progress: Vec<String>,
    pub completion_progress: Vec<String>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub message: String,
}

impl std::fmt::Display for GitHubSourceInstallFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}\nstdout:\n{}\nstderr:\n{}",
            self.message,
            String::from_utf8_lossy(&self.stdout),
            String::from_utf8_lossy(&self.stderr)
        )
    }
}

impl std::error::Error for GitHubSourceInstallFailure {}

pub(crate) fn source_install_failure(error: &anyhow::Error) -> Option<&GitHubSourceInstallFailure> {
    error.downcast_ref()
}

#[derive(Debug, Deserialize)]
struct SourcePetalToml {
    #[serde(default)]
    schema: Option<String>,
    #[serde(default)]
    source: Option<SourceSection>,
    #[serde(default)]
    build: Option<BuildSection>,
}

#[derive(Debug, Deserialize)]
struct SourceSection {
    kind: String,
    repository: String,
}

#[derive(Debug, Deserialize)]
struct BuildSection {
    command: String,
    #[serde(default)]
    outputs: Vec<String>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct PetalReleaseManifest {
    schema: String,
    petal_name: String,
    source_repository: String,
    source_commit: String,
    release_tag: String,
    archive: String,
    archive_sha256: String,
    package_hash: String,
    tooling_repository: String,
    tooling_commit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SemverTag {
    major: u64,
    minor: u64,
    patch: u64,
    tag: String,
}

pub(crate) fn parse_github_install_url(input: &str) -> Result<Option<GitHubRepo>> {
    if is_raw_remote_wasm(input) {
        bail!(
            "raw remote .wasm installs are not supported; install a trusted Petal source repository"
        );
    }

    if let Some(rest) = input.strip_prefix("git@github.com:") {
        let (owner, repo) = split_owner_repo(rest)?;
        return trusted_repo(owner, repo).map(Some);
    }

    if input.contains("://") {
        let url = Url::parse(input).with_context(|| format!("parse GitHub source URL {input}"))?;
        if url.host_str() != Some("github.com") {
            bail!(
                "unsupported GitHub source host {}; only github.com is supported",
                url.host_str().unwrap_or("<missing>")
            );
        }
        let mut segments = url
            .path_segments()
            .ok_or_else(|| anyhow!("GitHub source URL is missing owner/repo path"))?;
        let owner = segments
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("GitHub source URL is missing owner"))?;
        let repo = segments
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("GitHub source URL is missing repo"))?;
        if segments.next().is_some() {
            bail!("GitHub Petal source URLs must point at a repository root");
        }
        return trusted_repo(owner, repo).map(Some);
    }

    Ok(None)
}

#[cfg(test)]
pub(crate) fn install_github_source(
    home: &HomeDir,
    daemon: &Daemon,
    repo: &GitHubRepo,
    requested_ref: Option<&str>,
) -> Result<GitHubInstallOutput> {
    install_github_source_with_expectation(home, daemon, repo, requested_ref, None, None)
}

pub(crate) fn install_github_source_streaming(
    home: &HomeDir,
    daemon: &Daemon,
    repo: &GitHubRepo,
    requested_ref: Option<&str>,
    context: &bloom_daemon::ipc::IpcOperationContext,
) -> Result<GitHubInstallOutput> {
    install_github_source_with_expectation(home, daemon, repo, requested_ref, None, Some(context))
}

fn install_github_source_with_expectation(
    home: &HomeDir,
    daemon: &Daemon,
    repo: &GitHubRepo,
    requested_ref: Option<&str>,
    expected: Option<&PreinstalledPetal>,
    context: Option<&bloom_daemon::ipc::IpcOperationContext>,
) -> Result<GitHubInstallOutput> {
    let mut progress = Vec::new();
    record_source_progress(
        &mut progress,
        context,
        format!("Resolving {}", repo.canonical_url),
    )?;
    let cache = fetch_repo_cache(home, repo)?;
    let resolved = resolve_ref(&cache, repo, requested_ref)?;
    if let Some(expected) = expected
        && resolved.commit != expected.commit
    {
        bail!(
            "pre-installed Petal {} resolved commit {} does not match pinned commit {}",
            expected.name,
            resolved.commit,
            expected.commit
        );
    }
    if let Some(tag) = &resolved.selected_tag {
        record_source_progress(&mut progress, context, format!("Selected tag: {tag}"))?;
    }
    record_source_progress(
        &mut progress,
        context,
        format!("Resolved commit: {}", resolved.commit),
    )?;

    let tmp = tempfile::tempdir().context("create source checkout tempdir")?;
    checkout_source(&cache, tmp.path(), &resolved.commit)?;
    validate_source_manifest(tmp.path(), repo)?;

    record_source_progress(
        &mut progress,
        context,
        "Building source package...".to_owned(),
    )?;
    let build_output = match run_source_build_streaming(tmp.path(), context) {
        Ok(output) => output,
        Err(error) => {
            if let Some(failure) = error.downcast_ref::<SourceBuildFailure>() {
                return Err(anyhow::Error::new(GitHubSourceInstallFailure {
                    progress,
                    completion_progress: Vec::new(),
                    stdout: failure.stdout.clone(),
                    stderr: failure.stderr.clone(),
                    message: failure.message.clone(),
                }));
            }
            return Err(anyhow::Error::new(GitHubSourceInstallFailure {
                progress,
                completion_progress: Vec::new(),
                stdout: Vec::new(),
                stderr: Vec::new(),
                message: format!("{error:#}"),
            }));
        }
    };

    let mut completion_progress = Vec::new();
    let installed = (|| -> Result<_> {
        record_source_progress(
            &mut completion_progress,
            context,
            "Validating Petal package...".to_owned(),
        )?;
        let package = PreparedPetalPackage::from_dir(tmp.path())
            .context("validate generated Petal package")?;
        if let Some(expected) = expected {
            if package.name != expected.name {
                bail!(
                    "pre-installed Petal {} built unexpected package name {:?}",
                    expected.name,
                    package.name
                );
            }
            if let Some(expected_hash) = expected.expected_hash
                && package.hash != expected_hash
            {
                bail!(
                    "pre-installed Petal {} package hash {} does not match expected hash {}",
                    expected.name,
                    package.hash,
                    expected_hash
                );
            }
        }
        record_source_progress(
            &mut completion_progress,
            context,
            "Building Petal consent summary...".to_owned(),
        )?;
        let mut consent = petal_consent_summary(&package).context("build app consent summary")?;
        let bindings = daemon
            .config
            .petals
            .runtime
            .get(&consent.name)
            .map(|app| &app.endpoints)
            .cloned()
            .unwrap_or_default();
        bloom_petals::package::apply_petal_consent_endpoint_bindings(&mut consent, &bindings)
            .context("apply configured Petal endpoint bindings")?;
        let provenance = PetalSourceProvenance {
            source_kind: "github".to_string(),
            url: repo.canonical_url.clone(),
            owner: repo.owner.clone(),
            repo: repo.repo.clone(),
            requested_ref: resolved.requested_ref.clone(),
            resolved_commit: resolved.commit.clone(),
            selected_tag: resolved.selected_tag.clone(),
            package_hash: package.hash.clone(),
        };
        record_source_progress(
            &mut completion_progress,
            context,
            "Installing Petal package...".to_owned(),
        )?;
        ensure_source_install_connected(context)?;
        let detached = bloom_daemon::ipc::IpcOperationContext::detached();
        daemon
            .petals
            .check_activation(&package.hash, &package.name)
            .context("verify loaded Petal successor release information")?;
        let (result, meta, index) = context
            .unwrap_or(&detached)
            .commit_petal_package(&daemon.petals, package, Some(provenance.clone()), None)
            .context("install generated Petal package")?;
        Ok((result, meta, index, consent, provenance))
    })();
    let (result, meta, index, consent, provenance) = installed.map_err(|error| {
        anyhow::Error::new(GitHubSourceInstallFailure {
            progress: progress.clone(),
            completion_progress: completion_progress.clone(),
            stdout: build_output.stdout.clone(),
            stderr: build_output.stderr.clone(),
            message: format!("{error:#}"),
        })
    })?;

    Ok(GitHubInstallOutput {
        result,
        meta,
        index,
        consent,
        provenance,
        progress,
        build_stdout: build_output.stdout,
        build_stderr: build_output.stderr,
        completion_progress,
    })
}

/// How an already-installed owner relates to the pinned catalog entry.
///
/// Source provenance or an exact release-catalog hash identifies a known
/// installation. Unknown or contradictory identities are refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PreinstalledState {
    /// The installed package is the pinned release: same commit and hash, or,
    /// without source provenance, the pinned release's package hash.
    Current,
    /// Same Petal name, same trusted catalog repository, older pinned commit.
    Outdated { installed_commit: String },
    /// A known predecessor release installed from its archive without source metadata.
    CataloguedPredecessor { installed_hash: String },
}

pub(crate) fn ensure_preinstalled_petals(_home: &HomeDir, daemon: &Daemon) -> Result<Vec<String>> {
    ensure_preinstalled_petals_with(
        daemon,
        DEFAULT_PETALS,
        |name| preinstalled_petal(name).copied(),
        install_prebuilt_release_petal,
    )
}

/// Provision every canonical pre-installed Petal, replacing catalogued
/// installations that are pinned to an older commit.
///
/// `resolve` and `acquire` are injected so tests can drive the classification
/// and replacement logic against local fixtures without reaching GitHub.
fn ensure_preinstalled_petals_with(
    daemon: &Daemon,
    names: &[&str],
    resolve: impl Fn(&str) -> Option<PreinstalledPetal>,
    acquire: impl Fn(&Daemon, &PreinstalledPetal) -> Result<GitHubInstallOutput>,
) -> Result<Vec<String>> {
    let owners = daemon
        .petals
        .store()
        .list_petal_owners()
        .context("list installed Petal owners before provisioning")?;
    let owners = owners
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut ready = Vec::new();

    for &name in names {
        let entry = resolve(name).ok_or_else(|| anyhow!("unknown pre-installed Petal {name:?}"))?;
        let entry = &entry;
        if !entry.default_eligible {
            bail!(
                "pre-installed Petal {} is not eligible for triad activation: pinned ABI {} is not the triad payload-signing ABI",
                entry.name,
                entry.petal_abi
            );
        }
        let replacing = match owners.get(name) {
            Some(hash) => {
                let meta = daemon.petals.store().load_meta(hash).with_context(|| {
                    format!("load installed metadata for pre-installed Petal {name}")
                })?;
                // A refusal here (untrusted repository, missing provenance, or
                // an unexpected identity) stops init/serve with the old Petal
                // installed and active.
                match classify_existing_preinstalled(entry, &meta)? {
                    PreinstalledState::Current => {
                        println!(
                            "preinstalled_petal: {name} (already installed at {})",
                            &hash[..hash.len().min(bloom_petals::store::HASH_PREFIX_LEN)]
                        );
                        ready.push(name.to_owned());
                        continue;
                    }
                    PreinstalledState::Outdated { installed_commit } => {
                        println!(
                            "preinstalled_petal: updating {} from {} to {}",
                            entry.name, installed_commit, entry.commit
                        );
                        true
                    }
                    PreinstalledState::CataloguedPredecessor { installed_hash } => {
                        println!(
                            "preinstalled_petal: updating {} from package {} to {}",
                            entry.name, installed_hash, entry.commit
                        );
                        true
                    }
                }
            }
            None => {
                println!(
                    "preinstalled_petal: installing {} from {}@{}",
                    entry.name, entry.repository, entry.commit
                );
                false
            }
        };

        // No uninstall precedes this. The verified release installer downloads
        // and validates the pinned manifest, checksums, archive, package hash,
        // and source commit, and only then does the store atomically swap the
        // owner record. Any failure below leaves the previous owner active.
        let installed = acquire(daemon, entry)
        .with_context(|| {
            let action = if replacing { "update" } else { "provision" };
            format!(
                "{action} pre-installed Petal {} from {} release {} at commit {}; fix the cause and retry `bloom init`",
                entry.name, entry.repository, entry.release_tag, entry.commit
            )
        })?;
        validate_existing_preinstalled(entry, &installed.meta)?;
        println!(
            "preinstalled_petal: {} {} at petals/{}/",
            entry.name,
            if replacing { "updated" } else { "ready" },
            entry.name
        );
        ready.push(name.to_owned());
    }

    Ok(ready)
}

fn install_prebuilt_release_petal(
    daemon: &Daemon,
    entry: &PreinstalledPetal,
) -> Result<GitHubInstallOutput> {
    let context = bloom_daemon::ipc::IpcOperationContext::detached();
    prepare_prebuilt_release_petal(daemon, entry, &context)?.commit(daemon, &context, None)
}

pub(crate) struct PreparedReleasePetal {
    package: PreparedPetalPackage,
    consent: PetalConsentSummary,
    provenance: PetalSourceProvenance,
}

impl PreparedReleasePetal {
    pub(crate) fn commit(
        self,
        daemon: &Daemon,
        context: &bloom_daemon::ipc::IpcOperationContext,
        expected_owner: Option<Option<String>>,
    ) -> Result<GitHubInstallOutput> {
        daemon
            .petals
            .check_default_activation(&self.package.hash, &self.package.name)
            .context("verify loaded bundled Petal release information")?;
        let (result, meta, index) = context
            .commit_petal_package(
                &daemon.petals,
                self.package,
                Some(self.provenance.clone()),
                expected_owner,
            )
            .context("install pre-built Petal package")?;
        Ok(GitHubInstallOutput {
            result,
            meta,
            index,
            consent: self.consent,
            provenance: self.provenance,
            progress: Vec::new(),
            build_stdout: Vec::new(),
            build_stderr: Vec::new(),
            completion_progress: Vec::new(),
        })
    }
}

pub(crate) fn prepare_prebuilt_release_petal(
    daemon: &Daemon,
    entry: &PreinstalledPetal,
    context: &bloom_daemon::ipc::IpcOperationContext,
) -> Result<PreparedReleasePetal> {
    if context.is_cancelled() {
        bail!("Petal acquisition cancelled");
    }
    let repo = built_in_github_repo(entry.repository)?;
    let release_base = format!(
        "https://github.com/{}/{}/releases/download/{}",
        repo.owner, repo.repo, entry.release_tag
    );

    let manifest_file =
        tempfile::NamedTempFile::new().context("create Petal release manifest download")?;
    curl_download(
        &format!("{release_base}/petal-release.json"),
        manifest_file.path(),
        context,
    )?;
    let manifest: PetalReleaseManifest = serde_json::from_reader(
        std::fs::File::open(manifest_file.path()).context("open Petal release manifest")?,
    )
    .context("parse Petal release manifest")?;
    validate_release_manifest(entry, &repo, &manifest)?;

    let url = format!("{release_base}/{}", entry.archive);
    let archive = tempfile::NamedTempFile::new().context("create pre-installed Petal download")?;
    curl_download(&url, archive.path(), context)?;

    let checksums = tempfile::NamedTempFile::new().context("create release checksum download")?;
    curl_download(
        &format!("{release_base}/SHA256SUMS"),
        checksums.path(),
        context,
    )?;
    let archive_sha = verify_release_checksum(archive.path(), entry.archive, checksums.path())?;
    if !archive_sha.eq_ignore_ascii_case(&manifest.archive_sha256) {
        bail!(
            "Petal release manifest archive checksum does not match SHA256SUMS for {}",
            entry.archive
        );
    }
    prepare_prebuilt_petal_archive(daemon, entry, &manifest, archive.path())
}

/// A release file that could not be downloaded, which a later attempt can
/// get past. Checks of what was downloaded, such as its checksum, are not
/// marked: trying again cannot change them.
#[derive(Debug)]
pub(crate) struct DownloadFailed(String);

impl std::fmt::Display for DownloadFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "download {}", self.0)
    }
}

impl DownloadFailed {
    #[cfg(test)]
    pub(crate) fn of(url: &str) -> Self {
        Self(url.to_owned())
    }
}

fn curl_download(
    url: &str,
    output: &Path,
    context: &bloom_daemon::ipc::IpcOperationContext,
) -> Result<()> {
    curl(url, output, context).context(DownloadFailed(url.to_owned()))
}

fn curl(url: &str, output: &Path, context: &bloom_daemon::ipc::IpcOperationContext) -> Result<()> {
    let mut command = Command::new("curl");
    command
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--connect-timeout",
            "10",
            // Abort a stalled transfer, not a slow one: a 46 MB release archive
            // took longer than a fixed 120 s on a slow GitHub day (bloom#393).
            "--speed-limit",
            "1024",
            "--speed-time",
            "60",
            "--max-time",
            "900",
        ])
        .arg(url)
        .arg("--output")
        .arg(output);
    let result = run_bounded_command(
        &mut command,
        Some(context),
        std::time::Duration::from_secs(905),
    )
    .context("download pre-installed Petal release with curl")?;
    if !result.status.success() {
        bail!(
            "curl failed: {}",
            String::from_utf8_lossy(&result.stderr).trim_end()
        );
    }
    Ok(())
}

/// File-backed capture avoids pipe deadlocks while allowing cancellation and
/// a finite deadline, including for noninteractive Git network operations.
fn run_bounded_command(
    command: &mut Command,
    context: Option<&bloom_daemon::ipc::IpcOperationContext>,
    timeout: std::time::Duration,
) -> Result<std::process::Output> {
    ensure_source_install_connected(context)?;
    let stdout = tempfile::tempfile()?;
    let stderr = tempfile::tempfile()?;
    command
        .stdin(Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    let mut child = command.spawn().context("spawn acquisition command")?;
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        if context.is_some_and(|context| context.is_cancelled())
            || std::time::Instant::now() >= deadline
        {
            #[cfg(unix)]
            if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
            let _ = child.kill();
            let _ = child.wait();
            bail!("Petal acquisition cancelled or timed out");
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    use std::io::{Seek, SeekFrom};
    let read_output = |mut file: std::fs::File| -> Result<Vec<u8>> {
        file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    Ok(std::process::Output {
        status,
        stdout: read_output(stdout)?,
        stderr: read_output(stderr)?,
    })
}

fn verify_release_checksum(archive: &Path, name: &str, checksums: &Path) -> Result<String> {
    let body = std::fs::read_to_string(checksums)
        .with_context(|| format!("read Bloom release checksums from {}", checksums.display()))?;
    let expected = body
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let digest = fields.next()?;
            let file = fields.next()?.trim_start_matches('*');
            (file == name).then_some(digest)
        })
        .next()
        .ok_or_else(|| anyhow!("Bloom release checksums do not contain {name}"))?;
    if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("Bloom release checksum for {name} is malformed");
    }

    let mut file = std::fs::File::open(archive)
        .with_context(|| format!("open downloaded Petal archive {}", archive.display()))?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher).context("hash downloaded Petal archive")?;
    let actual = hex::encode(hasher.finalize());
    if !actual.eq_ignore_ascii_case(expected) {
        bail!("Petal release checksum verification failed for {name}");
    }
    Ok(actual)
}

fn validate_release_manifest(
    entry: &PreinstalledPetal,
    repo: &GitHubRepo,
    manifest: &PetalReleaseManifest,
) -> Result<()> {
    if manifest.schema != "bloom.petal.release.v1" {
        bail!(
            "unsupported Petal release manifest schema {:?}",
            manifest.schema
        );
    }
    let expected_repository = format!("{}/{}", repo.owner, repo.repo);
    if manifest.petal_name != entry.name
        || manifest.source_repository != expected_repository
        || manifest.source_commit != entry.commit
        || manifest.release_tag != entry.release_tag
        || manifest.archive != entry.archive
    {
        bail!("Petal release manifest does not match the pinned catalog entry");
    }
    for (label, digest) in [
        ("archive_sha256", manifest.archive_sha256.as_str()),
        ("package_hash", manifest.package_hash.as_str()),
    ] {
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            bail!("Petal release manifest {label} is not a 64-character hexadecimal digest");
        }
    }
    if manifest.tooling_commit.len() != 40
        || !manifest
            .tooling_commit
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("Petal release manifest tooling_commit is not a full Git commit");
    }
    if manifest.tooling_repository != "bloom-directory/petal" {
        bail!("Petal release manifest names an untrusted tooling repository");
    }
    if manifest.archive_sha256 != entry.archive_sha256 {
        bail!("Petal release manifest archive hash does not match the catalog");
    }
    if manifest.tooling_commit != entry.tooling_commit {
        bail!("Petal release manifest tooling commit does not match the catalog");
    }
    if let Some(expected_hash) = entry.expected_hash
        && manifest.package_hash != expected_hash
    {
        bail!("Petal release manifest package hash does not match the catalog");
    }
    Ok(())
}

#[cfg(test)]
fn install_prebuilt_petal_archive(
    daemon: &Daemon,
    entry: &PreinstalledPetal,
    release: &PetalReleaseManifest,
    archive: &Path,
) -> Result<GitHubInstallOutput> {
    prepare_prebuilt_petal_archive(daemon, entry, release, archive)?.commit(
        daemon,
        &bloom_daemon::ipc::IpcOperationContext::detached(),
        None,
    )
}

fn prepare_prebuilt_petal_archive(
    daemon: &Daemon,
    entry: &PreinstalledPetal,
    release: &PetalReleaseManifest,
    archive: &Path,
) -> Result<PreparedReleasePetal> {
    let file = std::fs::File::open(archive)
        .with_context(|| format!("open pre-installed Petal archive {}", archive.display()))?;
    let package = PreparedPetalPackage::from_reader(GzDecoder::new(file))
        .context("validate pre-installed Petal release archive")?;
    if package.name != entry.name {
        bail!(
            "pre-installed Petal {} archive contains unexpected package {:?}",
            entry.name,
            package.name
        );
    }
    if package.hash != release.package_hash {
        bail!(
            "pre-installed Petal {} package hash {} does not match release manifest hash {}",
            entry.name,
            package.hash,
            release.package_hash
        );
    }
    if let Some(expected_hash) = entry.expected_hash
        && package.hash != expected_hash
    {
        bail!(
            "pre-installed Petal {} package hash {} does not match expected hash {}",
            entry.name,
            package.hash,
            expected_hash
        );
    }
    validate_release_authority(entry, &package)?;

    let mut consent = petal_consent_summary(&package).context("build Petal consent summary")?;
    let bindings = daemon
        .config
        .petals
        .runtime
        .get(&consent.name)
        .map(|app| &app.endpoints)
        .cloned()
        .unwrap_or_default();
    bloom_petals::package::apply_petal_consent_endpoint_bindings(&mut consent, &bindings)
        .context("apply configured Petal endpoint bindings")?;

    let repo = built_in_github_repo(entry.repository)?;
    let provenance = PetalSourceProvenance {
        source_kind: "github".to_string(),
        url: repo.canonical_url,
        owner: repo.owner,
        repo: repo.repo,
        requested_ref: entry.release_tag.to_string(),
        resolved_commit: entry.commit.to_string(),
        selected_tag: Some(entry.release_tag.to_string()),
        package_hash: package.hash.clone(),
    };
    Ok(PreparedReleasePetal {
        package,
        consent,
        provenance,
    })
}

pub(crate) fn preinstalled_petal(name: &str) -> Option<&'static PreinstalledPetal> {
    match name {
        "polymarket" => Some(&PREINSTALLED_POLYMARKET),
        "hyperliquid" => Some(&PREINSTALLED_HYPERLIQUID),
        "near-intents" => Some(&PREINSTALLED_NEAR_INTENTS),
        "feedback" => Some(&PREINSTALLED_FEEDBACK),
        "safe" => Some(&PREINSTALLED_SAFE),
        "pendle" => Some(&PREINSTALLED_PENDLE),
        "enso" => Some(&PREINSTALLED_ENSO),
        "gasless" => Some(&PREINSTALLED_GASLESS),
        "privacy-pools" => Some(&PREINSTALLED_PRIVACY_POOLS),
        "venice-x402" => Some(&PREINSTALLED_VENICE_X402),
        "tolly" => Some(&PREINSTALLED_TOLLY),
        _ => None,
    }
}

/// Bundled releases whose signed lineage also controls private-state
/// carry-forward. Non-authority Petals receive a lineage-only catalog record.
pub(crate) fn release_lineage_petals() -> [&'static PreinstalledPetal; 7] {
    [
        &PREINSTALLED_POLYMARKET,
        &PREINSTALLED_HYPERLIQUID,
        &PREINSTALLED_ENSO,
        &PREINSTALLED_NEAR_INTENTS,
        &PREINSTALLED_FEEDBACK,
        &PREINSTALLED_SAFE,
        &PREINSTALLED_PENDLE,
    ]
}

fn validate_release_authority(
    entry: &PreinstalledPetal,
    package: &PreparedPetalPackage,
) -> Result<()> {
    if !entry.default_eligible {
        return Ok(());
    }
    let declared = entry
        .authority_routes
        .iter()
        .map(|route| (route.route_id, route))
        .collect::<std::collections::BTreeMap<_, _>>();
    if declared.len() != entry.authority_routes.len() {
        bail!(
            "pre-installed Petal {} has duplicate authority routes",
            entry.name
        );
    }
    for route in &package.route_index.routes {
        let mut actual = route
            .key_derive_operation_classes
            .iter()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        if let Some(intent) = route.install_metadata.sign_intent.as_deref() {
            actual.insert(intent);
        }
        let expected = declared
            .get(route.route_id.as_str())
            .map(|declaration| {
                declaration
                    .operation_classes
                    .iter()
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>()
            })
            .unwrap_or_default();
        if actual != expected {
            bail!(
                "pre-installed Petal {} route {} authority differs from the release declaration",
                entry.name,
                route.route_id
            );
        }
    }
    if entry.authority_routes.iter().any(|declaration| {
        !package
            .route_index
            .routes
            .iter()
            .any(|route| route.route_id == declaration.route_id)
    }) {
        bail!(
            "pre-installed Petal {} declares an absent authority route",
            entry.name
        );
    }
    Ok(())
}

/// Classify an installed owner against the pinned catalog entry.
///
/// Returns `Current` when the installation is already the pinned commit and
/// hash, and `Outdated` when it is the same Petal from the same trusted catalog
/// repository at a different commit. An installation without source
/// provenance is `Current` when its package hash is the pinned hash, or a
/// `CataloguedPredecessor` when its hash is explicitly listed by the pinned
/// release. Unknown hashes, different repositories and contradictory identities
/// are refused. Replacement still requires the normal verified release and
/// activation checks, including the signed state-migration lineage.
pub(crate) fn classify_existing_preinstalled(
    expected: &PreinstalledPetal,
    meta: &bloom_petals::meta::PetalMeta,
) -> Result<PreinstalledState> {
    let package = meta
        .petal
        .as_ref()
        .ok_or_else(|| anyhow!("installed owner {} is not a Petal package", expected.name))?;
    if package.name != expected.name {
        bail!(
            "installed owner {} reports unexpected package name {:?}",
            expected.name,
            package.name
        );
    }
    // A local install of a pinned release archive records no source, but the
    // package hash is content-derived: matching a catalogued release hash
    // identifies the same bytes as that release.
    let Some(source) = meta.source.as_ref() else {
        if expected.expected_hash == Some(meta.hash.as_str()) {
            return Ok(PreinstalledState::Current);
        }
        if expected
            .predecessor_package_hashes
            .contains(&meta.hash.as_str())
        {
            return Ok(PreinstalledState::CataloguedPredecessor {
                installed_hash: meta.hash.clone(),
            });
        }
        bail!(
            "pre-installed Petal {} is installed without source provenance and its hash {} is not a catalogued predecessor; Bloom will not overwrite it automatically",
            expected.name,
            meta.hash
        );
    };
    let expected_repo = expected
        .repository
        .strip_prefix("https://github.com/")
        .unwrap_or(expected.repository);
    let actual_repo = format!("{}/{}", source.owner, source.repo);
    if source.source_kind != "github" || actual_repo != expected_repo {
        bail!(
            "pre-installed Petal {} is already owned by {}@{} instead of {}@{}; Bloom will not overwrite it automatically",
            expected.name,
            actual_repo,
            source.resolved_commit,
            expected_repo,
            expected.commit
        );
    }
    // The provenance record must describe the package it is attached to before
    // any of it can be trusted to authorise a replacement.
    if source.package_hash != meta.hash {
        bail!(
            "pre-installed Petal {} source provenance hash {} does not match installed hash {}",
            expected.name,
            source.package_hash,
            meta.hash
        );
    }
    if source.resolved_commit != expected.commit {
        return Ok(PreinstalledState::Outdated {
            installed_commit: source.resolved_commit.clone(),
        });
    }
    // The pinned commit must reproduce the pinned artifact. A package claiming
    // this commit with a different hash is an unexpected identity, not an
    // upgrade candidate.
    if let Some(expected_hash) = expected.expected_hash
        && meta.hash != expected_hash
    {
        bail!(
            "pre-installed Petal {} hash {} does not match expected hash {}",
            expected.name,
            meta.hash,
            expected_hash
        );
    }
    Ok(PreinstalledState::Current)
}

/// Require that an installed owner is exactly the pinned catalog entry.
///
/// Used to re-verify what the store committed after an install or update.
fn validate_existing_preinstalled(
    expected: &PreinstalledPetal,
    meta: &bloom_petals::meta::PetalMeta,
) -> Result<()> {
    match classify_existing_preinstalled(expected, meta)? {
        PreinstalledState::Current => Ok(()),
        PreinstalledState::Outdated { installed_commit } => bail!(
            "pre-installed Petal {} is installed at commit {} instead of the pinned commit {}",
            expected.name,
            installed_commit,
            expected.commit
        ),
        PreinstalledState::CataloguedPredecessor { installed_hash } => bail!(
            "pre-installed Petal {} is still installed at predecessor package {} instead of the pinned package",
            expected.name,
            installed_hash
        ),
    }
}

fn is_raw_remote_wasm(input: &str) -> bool {
    (input.starts_with("http://")
        || input.starts_with("https://")
        || input.starts_with("git@")
        || input.starts_with("ssh://"))
        && input
            .split(['?', '#'])
            .next()
            .is_some_and(|path| path.ends_with(".wasm"))
}

fn split_owner_repo(path: &str) -> Result<(&str, &str)> {
    let path = path.strip_suffix(".git").unwrap_or(path);
    let mut segments = path.split('/');
    let owner = segments
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("GitHub source URL is missing owner"))?;
    let repo = segments
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("GitHub source URL is missing repo"))?;
    if segments.next().is_some() {
        bail!("GitHub Petal source URLs must point at a repository root");
    }
    Ok((owner, repo))
}

fn trusted_repo(owner: &str, repo: &str) -> Result<GitHubRepo> {
    if owner != TRUSTED_GITHUB_OWNER {
        bail!("unsupported GitHub owner {owner}; trusted owner is {TRUSTED_GITHUB_OWNER}");
    }
    github_repo(owner, repo)
}

fn built_in_github_repo(repository: &str) -> Result<GitHubRepo> {
    let path = repository
        .strip_prefix("https://github.com/")
        .ok_or_else(|| anyhow!("built-in Petal repository must use canonical GitHub HTTPS URL"))?;
    let (owner, repo) = split_owner_repo(path)?;
    github_repo(owner, repo)
}

fn github_repo(owner: &str, repo: &str) -> Result<GitHubRepo> {
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    if repo.is_empty() || repo.contains('/') {
        bail!("GitHub source URL has invalid repository name");
    }
    Ok(GitHubRepo {
        owner: owner.to_string(),
        repo: repo.to_string(),
        canonical_url: format!("https://github.com/{owner}/{repo}"),
        clone_url: format!("https://github.com/{owner}/{repo}.git"),
    })
}

fn fetch_repo_cache(home: &HomeDir, repo: &GitHubRepo) -> Result<PathBuf> {
    let cache = home
        .root()
        .join("petals")
        .join("source-cache")
        .join("github")
        .join(&repo.owner)
        .join(format!("{}.git", repo.repo));
    if cache.exists() {
        git(
            Some(&cache),
            &[
                "fetch",
                "--prune",
                "--tags",
                "origin",
                "+refs/heads/*:refs/remotes/origin/*",
                "+refs/tags/*:refs/tags/*",
            ],
        )
        .with_context(|| format!("fetch GitHub source cache {}", cache.display()))?;
    } else {
        let parent = cache
            .parent()
            .ok_or_else(|| anyhow!("source cache path has no parent"))?;
        std::fs::create_dir_all(parent)?;
        let cache_arg = cache.to_string_lossy().to_string();
        git(
            None,
            &["clone", "--bare", "--quiet", &repo.clone_url, &cache_arg],
        )
        .with_context(|| format!("clone GitHub source {}", repo.canonical_url))?;
    }
    Ok(cache)
}

#[derive(Debug)]
struct ResolvedRef {
    requested_ref: String,
    commit: String,
    selected_tag: Option<String>,
}

fn resolve_ref(
    cache: &Path,
    repo: &GitHubRepo,
    requested_ref: Option<&str>,
) -> Result<ResolvedRef> {
    if let Some(requested_ref) = requested_ref {
        let commit = resolve_explicit_ref(cache, requested_ref).with_context(|| {
            format!(
                "GitHub Petal ref {requested_ref:?} was not found in {}",
                repo.canonical_url
            )
        })?;
        let selected_tag = explicit_tag_commit(cache, requested_ref)
            .ok()
            .filter(|tag_commit| tag_commit == &commit)
            .map(|_| requested_ref.to_string());
        return Ok(ResolvedRef {
            requested_ref: requested_ref.to_string(),
            commit,
            selected_tag,
        });
    }

    let tags = git_stdout(Some(cache), &["tag", "--list"])?;
    let selected = latest_semver_tag(tags.lines()).ok_or_else(|| {
        anyhow!(
            "no SemVer tags found for {}; pass --ref <branch-or-sha> or publish a tag",
            repo.canonical_url
        )
    })?;
    let commit = resolve_explicit_ref(cache, &selected.tag)?;
    Ok(ResolvedRef {
        requested_ref: selected.tag.clone(),
        commit,
        selected_tag: Some(selected.tag),
    })
}

fn resolve_explicit_ref(cache: &Path, requested_ref: &str) -> Result<String> {
    let mut candidates = Vec::with_capacity(4);
    if is_full_commit_id(requested_ref) {
        candidates.push(requested_ref.to_string());
    }
    candidates.extend([
        format!("refs/tags/{requested_ref}"),
        format!("refs/remotes/origin/{requested_ref}"),
        requested_ref.to_string(),
    ]);

    for candidate in candidates {
        let rev = format!("{candidate}^{{commit}}");
        if let Ok(commit) = git_stdout(Some(cache), &["rev-parse", "--verify", "--quiet", &rev]) {
            let commit = commit.trim().to_string();
            if !commit.is_empty() {
                return Ok(commit);
            }
        }
    }
    bail!("ref not found")
}

fn is_full_commit_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn explicit_tag_commit(cache: &Path, requested_ref: &str) -> Result<String> {
    let rev = format!("refs/tags/{requested_ref}^{{commit}}");
    let commit = git_stdout(Some(cache), &["rev-parse", "--verify", "--quiet", &rev])?;
    let commit = commit.trim().to_string();
    if commit.is_empty() {
        bail!("tag not found")
    }
    Ok(commit)
}

fn checkout_source(cache: &Path, root: &Path, commit: &str) -> Result<()> {
    let cache_arg = cache.to_string_lossy().to_string();
    let root_arg = root.to_string_lossy().to_string();
    git(None, &["clone", "--quiet", &cache_arg, &root_arg]).context("clone cached source")?;
    git(Some(root), &["checkout", "--quiet", "--detach", commit]).context("checkout source ref")?;
    Ok(())
}

fn validate_source_manifest(root: &Path, repo: &GitHubRepo) -> Result<()> {
    let manifest = read_source_manifest(root)?;
    if manifest.schema.as_deref() != Some("bloom.petal.package.v1") {
        bail!("GitHub Petal source must declare schema = \"bloom.petal.package.v1\"");
    }
    let source = manifest
        .source
        .as_ref()
        .ok_or_else(|| anyhow!("GitHub Petal source petal.toml is missing [source]"))?;
    if source.kind != "github" {
        bail!("GitHub Petal source petal.toml must set [source] kind = \"github\"");
    }
    let expected = format!("{}/{}", repo.owner, repo.repo);
    if source.repository != expected {
        bail!(
            "GitHub Petal source repository mismatch: petal.toml declares {}, URL is {}",
            source.repository,
            expected
        );
    }
    if manifest.build.is_none() {
        bail!("GitHub Petal source petal.toml is missing [build] command");
    }
    Ok(())
}

fn record_source_progress(
    retained: &mut Vec<String>,
    context: Option<&bloom_daemon::ipc::IpcOperationContext>,
    line: String,
) -> Result<()> {
    if let Some(context) = context
        && !context.emit(
            bloom_daemon::ipc::IpcOutputStream::Stdout,
            format!("{line}\n").into_bytes(),
        )
    {
        bail!("Petal source install cancelled by disconnected client");
    }
    retained.push(line);
    Ok(())
}

fn ensure_source_install_connected(
    context: Option<&bloom_daemon::ipc::IpcOperationContext>,
) -> Result<()> {
    if context.is_some_and(|context| context.is_cancelled()) {
        bail!("Petal source install cancelled by disconnected client");
    }
    Ok(())
}

#[cfg(test)]
fn run_source_build(root: &Path) -> Result<SourceBuildOutput> {
    run_source_build_streaming(root, None)
}

fn run_source_build_streaming(
    root: &Path,
    context: Option<&bloom_daemon::ipc::IpcOperationContext>,
) -> Result<SourceBuildOutput> {
    let manifest = read_source_manifest(root)?;
    let build = manifest
        .build
        .ok_or_else(|| anyhow!("GitHub Petal source petal.toml is missing [build] command"))?;
    validate_repo_relative_path(&build.command, "build.command")?;
    let command = root.join(&build.command);
    if !command.is_file() {
        bail!("build command missing: {}", build.command);
    }
    let mut build_command = Command::new(&command);
    build_command
        .current_dir(root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        build_command.process_group(0);
    }
    let mut child = spawn_source_build(&mut build_command)
        .with_context(|| format!("run build command {}", build.command))?;
    let stdout = child.stdout.take().context("capture source-build stdout")?;
    let stderr = child.stderr.take().context("capture source-build stderr")?;
    let stdout_context = context.cloned();
    let stderr_context = context.cloned();
    let stdout_reader = std::thread::spawn(move || {
        capture_bounded_stream(
            stdout,
            stdout_context.as_ref(),
            bloom_daemon::ipc::IpcOutputStream::Stdout,
        )
    });
    let stderr_reader = std::thread::spawn(move || {
        capture_bounded_stream(
            stderr,
            stderr_context.as_ref(),
            bloom_daemon::ipc::IpcOutputStream::Stderr,
        )
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
    let status = loop {
        if context.is_some_and(|context| context.is_cancelled())
            || std::time::Instant::now() >= deadline
        {
            #[cfg(unix)]
            if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
            #[cfg(not(unix))]
            let _ = child.kill();
            let _ = child.wait();
            let _ = join_captured_stream(stdout_reader, "stdout");
            let _ = join_captured_stream(stderr_reader, "stderr");
            bail!("Petal source build cancelled or timed out");
        }
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("wait for build command {}", build.command))?
        {
            break status;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let stdout = join_captured_stream(stdout_reader, "stdout")?;
    let stderr = join_captured_stream(stderr_reader, "stderr")?;
    if !status.success() {
        return Err(anyhow::Error::new(SourceBuildFailure {
            message: format!(
                "build command failed: {} (status {})",
                build.command, status
            ),
            stdout,
            stderr,
        }));
    }
    for output in build.outputs {
        if let Err(error) = validate_repo_relative_path(&output, "build.outputs") {
            return Err(anyhow::Error::new(SourceBuildFailure {
                message: format!("{error:#}"),
                stdout,
                stderr,
            }));
        }
        if !root.join(&output).is_dir() {
            return Err(anyhow::Error::new(SourceBuildFailure {
                message: format!("build output missing: {output}"),
                stdout,
                stderr,
            }));
        }
    }
    Ok(SourceBuildOutput { stdout, stderr })
}

fn spawn_source_build(command: &mut Command) -> std::io::Result<Child> {
    for retry in 0..=4 {
        match command.spawn() {
            Ok(child) => return Ok(child),
            Err(error) if error.kind() == ErrorKind::ExecutableFileBusy && retry < 4 => {
                // A freshly materialized script can remain transiently busy on
                // Linux overlay filesystems. Retry only that kernel condition.
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("the source-build spawn loop always returns")
}

fn capture_bounded_stream(
    mut reader: impl Read,
    context: Option<&bloom_daemon::ipc::IpcOperationContext>,
    stream: bloom_daemon::ipc::IpcOutputStream,
) -> std::io::Result<Vec<u8>> {
    let mut retained = Vec::with_capacity(SOURCE_BUILD_STREAM_LIMIT);
    let mut omitted = 0usize;
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        if let Some(context) = context
            && !context.emit(stream, buffer[..read].to_vec())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "Petal source output client disconnected",
            ));
        }
        let remaining = SOURCE_BUILD_STREAM_LIMIT.saturating_sub(retained.len());
        let keep = remaining.min(read);
        retained.extend_from_slice(&buffer[..keep]);
        omitted = omitted.saturating_add(read - keep);
    }
    if omitted > 0 {
        retained.extend_from_slice(
            format!("\n[bloom: output truncated; {omitted} bytes omitted]\n").as_bytes(),
        );
    }
    Ok(retained)
}

fn join_captured_stream(
    reader: std::thread::JoinHandle<std::io::Result<Vec<u8>>>,
    stream: &str,
) -> Result<Vec<u8>> {
    reader
        .join()
        .map_err(|_| anyhow!("source-build {stream} reader panicked"))?
        .with_context(|| format!("read source-build {stream}"))
}

fn read_source_manifest(root: &Path) -> Result<SourcePetalToml> {
    let petal_toml = root.join("petal.toml");
    let body = std::fs::read_to_string(&petal_toml)
        .with_context(|| format!("read {}", petal_toml.display()))?;
    toml::from_str(&body).context("parse source petal.toml")
}

fn validate_repo_relative_path(path: &str, field: &str) -> Result<()> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.bytes().any(|b| b == 0)
        || path
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        bail!("{field} must be a repository-relative path");
    }
    Ok(())
}

fn latest_semver_tag<'a>(tags: impl Iterator<Item = &'a str>) -> Option<SemverTag> {
    tags.filter_map(parse_semver_tag).max()
}

fn parse_semver_tag(tag: &str) -> Option<SemverTag> {
    let version = tag.strip_prefix('v').unwrap_or(tag);
    let mut parts = version.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(SemverTag {
        major,
        minor,
        patch,
        tag: tag.to_string(),
    })
}

fn git(cwd: Option<&Path>, args: &[&str]) -> Result<()> {
    let output = git_output(cwd, args)?;
    if output.status.success() {
        return Ok(());
    }
    bail!(
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    )
}

fn git_stdout(cwd: Option<&Path>, args: &[&str]) -> Result<String> {
    let output = git_output(cwd, args)?;
    if !output.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn git_output(cwd: Option<&Path>, args: &[&str]) -> Result<std::process::Output> {
    let mut command = Command::new("git");
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    command.args(args);
    command.env("GIT_TERMINAL_PROMPT", "0");
    run_bounded_command(&mut command, None, std::time::Duration::from_secs(120))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bloom_petals::meta::{PetalMeta, PetalMode, PetalPackageMeta, PetalSourceProvenance};
    use bloom_proto::HomeDir;
    use bloom_vfs::VfsPath;
    use bloom_vfs::handler::Handler;
    use tempfile::TempDir;

    #[test]
    fn parses_supported_github_urls() {
        for raw in [
            "https://github.com/bloom-directory/bloom-petal-polymarket",
            "https://github.com/bloom-directory/bloom-petal-polymarket.git",
            "git@github.com:bloom-directory/bloom-petal-polymarket.git",
        ] {
            let parsed = parse_github_install_url(raw).unwrap().unwrap();
            assert_eq!(parsed.owner, "bloom-directory");
            assert_eq!(parsed.repo, "bloom-petal-polymarket");
            assert_eq!(
                parsed.canonical_url,
                "https://github.com/bloom-directory/bloom-petal-polymarket"
            );
            assert_eq!(
                parsed.clone_url,
                "https://github.com/bloom-directory/bloom-petal-polymarket.git"
            );
        }
    }

    #[test]
    fn rejects_untrusted_owner_and_raw_wasm() {
        let err = parse_github_install_url("https://github.com/other/petal")
            .unwrap_err()
            .to_string();
        assert!(err.contains("unsupported GitHub owner"));

        let err =
            parse_github_install_url("https://github.com/bloom-directory/petal/raw/main/a.wasm")
                .unwrap_err()
                .to_string();
        assert!(err.contains("raw remote .wasm"));
    }

    #[test]
    fn selects_latest_semver_like_tag() {
        let latest = latest_semver_tag(["v0.1.0", "v0.10.0", "junk", "0.2.1"].into_iter()).unwrap();
        assert_eq!(latest.tag, "v0.10.0");
    }

    #[test]
    #[ignore = "requires downloaded release assets in BLOOM_PETAL_RELEASE_ASSETS"]
    fn published_release_assets_match_pins_and_authority() {
        let root = PathBuf::from(std::env::var_os("BLOOM_PETAL_RELEASE_ASSETS").unwrap());
        let selected = std::env::var("BLOOM_PETAL_RELEASE_NAME").ok();
        assert!(
            selected
                .as_deref()
                .is_none_or(|name| DEFAULT_PETALS.contains(&name))
        );
        let home = tempfile::tempdir().unwrap();
        let daemon = Daemon::from_home(HomeDir::at(home.path())).unwrap();
        for name in DEFAULT_PETALS {
            if selected
                .as_deref()
                .is_some_and(|selected| selected != *name)
            {
                continue;
            }
            let entry = preinstalled_petal(name).unwrap();
            let dir = root.join(name);
            let manifest: PetalReleaseManifest =
                serde_json::from_slice(&std::fs::read(dir.join("petal-release.json")).unwrap())
                    .unwrap();
            let repo = built_in_github_repo(entry.repository).unwrap();
            validate_release_manifest(entry, &repo, &manifest).unwrap();
            let archive = dir.join(entry.archive);
            assert_eq!(
                verify_release_checksum(&archive, entry.archive, &dir.join("SHA256SUMS")).unwrap(),
                entry.archive_sha256
            );
            prepare_prebuilt_petal_archive(&daemon, entry, &manifest, &archive)
                .unwrap_or_else(|error| panic!("{name}: {error:#}"));
        }
    }

    /// The producer gate's source-built packages must carry the route
    /// authority table the installer enforces for the catalog entry. Their
    /// hash is not compared: releases build with the floating stable Rust of
    /// release day, so a source build does not reproduce expected_hash.
    #[test]
    #[ignore = "requires rebuilt packages via BLOOM_PM80_POLYMARKET_ROOT and BLOOM_PM80_HYPERLIQUID_ROOT"]
    fn source_built_signing_packages_match_catalog_authority() {
        for (name, variable) in [
            ("polymarket", "BLOOM_PM80_POLYMARKET_ROOT"),
            ("hyperliquid", "BLOOM_PM80_HYPERLIQUID_ROOT"),
        ] {
            let entry = preinstalled_petal(name).unwrap();
            let package = bloom_petals::package::build_petal_package_dir(
                std::env::var_os(variable).expect(variable),
            )
            .unwrap();
            validate_release_authority(entry, &package)
                .unwrap_or_else(|error| panic!("{name}: {error:#}"));
        }
    }

    #[test]
    fn built_in_entries_are_immutable_and_incompatible_petals_are_absent() {
        let near = preinstalled_petal("near-intents").unwrap();
        assert_eq!(near.release_tag, "v0.1.6");
        assert_eq!(near.commit.len(), 40);
        assert_eq!(near.archive, "near-intents-v0.1.6.petal.tar.gz");
        assert!(near.repository.ends_with("/bloom-petal-near"));
        let enso = preinstalled_petal("enso").unwrap();
        assert_eq!(enso.release_tag, "v0.1.7");
        assert_eq!(enso.commit, ENSO_RELEASE_COMMIT);
        assert_eq!(enso.archive, "enso-v0.1.7.petal.tar.gz");
        assert!(enso.repository.ends_with("/bloom-petal-enso"));
        for name in [
            "polymarket",
            "hyperliquid",
            "near-intents",
            "feedback",
            "safe",
            "pendle",
            "enso",
            "gasless",
            "privacy-pools",
            "venice-x402",
            "tolly",
        ] {
            let entry = preinstalled_petal(name).unwrap();
            assert_eq!(entry.name, name);
            assert_eq!(entry.commit.len(), 40);
            assert!(entry.expected_hash.is_some());
            assert_eq!(
                entry.default_eligible,
                matches!(
                    name,
                    "polymarket"
                        | "hyperliquid"
                        | "enso"
                        | "near-intents"
                        | "feedback"
                        | "safe"
                        | "pendle"
                )
            );
        }
        let tolly = preinstalled_petal("tolly").unwrap();
        assert_eq!(
            tolly.repository,
            "https://github.com/TollyLabs/bloom-petal-tolly"
        );
        assert_eq!(
            built_in_github_repo(tolly.repository).unwrap().owner,
            "TollyLabs"
        );
        assert!(preinstalled_petal("unknown").is_none());
    }

    #[test]
    fn existing_preinstalled_package_must_match_source_commit_and_hash() {
        let entry = preinstalled_petal("near-intents").unwrap();
        let hash = entry.expected_hash.unwrap().to_string();
        let mut meta = PetalMeta {
            hash: hash.clone(),
            replaced: None,
            size: 1,
            installed_at_ms: 1,
            name: Some("near-intents".into()),
            caps: Default::default(),
            mode: PetalMode::Local,
            petal: Some(PetalPackageMeta {
                name: "near-intents".into(),
                petal_root: "near-intents".into(),
                route_index_schema: "test".into(),
            }),
            source: Some(PetalSourceProvenance {
                source_kind: "github".into(),
                url: entry.repository.into(),
                owner: "bloom-directory".into(),
                repo: "bloom-petal-near".into(),
                requested_ref: entry.commit.into(),
                resolved_commit: entry.commit.into(),
                selected_tag: None,
                package_hash: hash,
            }),
        };
        assert_eq!(
            classify_existing_preinstalled(entry, &meta).unwrap(),
            PreinstalledState::Current
        );
        validate_existing_preinstalled(entry, &meta).unwrap();

        // Same Petal, same trusted repository, older pinned commit: update.
        meta.source.as_mut().unwrap().resolved_commit = "b".repeat(40);
        assert_eq!(
            classify_existing_preinstalled(entry, &meta).unwrap(),
            PreinstalledState::Outdated {
                installed_commit: "b".repeat(40)
            }
        );

        // A different repository is never overwritten, however stale it is.
        meta.source.as_mut().unwrap().repo = "bloom-petal-impostor".into();
        let err = classify_existing_preinstalled(entry, &meta)
            .unwrap_err()
            .to_string();
        assert!(err.contains("will not overwrite it automatically"), "{err}");

        meta.source.as_mut().unwrap().repo = "bloom-petal-near".into();
        meta.source.as_mut().unwrap().resolved_commit = entry.commit.into();
        meta.source.as_mut().unwrap().package_hash = "c".repeat(64);
        let err = classify_existing_preinstalled(entry, &meta)
            .unwrap_err()
            .to_string();
        assert!(err.contains("provenance hash"), "{err}");

        // The pinned commit must reproduce the pinned artifact.
        meta.hash = "c".repeat(64);
        let err = classify_existing_preinstalled(entry, &meta)
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not match expected hash"), "{err}");

        // Provenance-free ownership of the pinned bytes is the pinned release.
        meta.hash = entry.expected_hash.unwrap().into();
        meta.source = None;
        assert_eq!(
            classify_existing_preinstalled(entry, &meta).unwrap(),
            PreinstalledState::Current
        );

        // Provenance-free ownership of any other package is refused outright.
        meta.hash = "c".repeat(64);
        let err = classify_existing_preinstalled(entry, &meta)
            .unwrap_err()
            .to_string();
        assert!(err.contains("without source provenance"), "{err}");
    }

    const NEAR_OLD_COMMIT: &str = "1111111111111111111111111111111111111111";
    const NEAR_NEW_COMMIT: &str = "2222222222222222222222222222222222222222";
    const NEAR_REPO: &str = "bloom-petal-near";

    /// A built `near-intents` package plus the release archive carrying it.
    struct PetalRelease {
        package: PreparedPetalPackage,
        archive: tempfile::NamedTempFile,
    }

    fn build_near_release(version: &str) -> PetalRelease {
        let source = tempfile::tempdir().unwrap();
        write_named_source_repo(
            &source,
            NEAR_REPO,
            "near-intents",
            true,
            &BuildScript::Success,
            version,
        )
        .unwrap();
        run_source_build(source.path()).unwrap();
        let package = PreparedPetalPackage::from_dir(source.path()).unwrap();
        let archive = tempfile::NamedTempFile::new().unwrap();
        let mut encoder =
            flate2::write::GzEncoder::new(archive.reopen().unwrap(), flate2::Compression::best());
        package.write_petal_tar(&mut encoder).unwrap();
        encoder.finish().unwrap();
        PetalRelease { package, archive }
    }

    #[test]
    fn eligible_nonauthority_release_rejects_undeclared_signing_class() {
        let mut release = build_near_release("authority-check");
        let entry = preinstalled_petal("near-intents").unwrap();
        validate_release_authority(entry, &release.package).unwrap();
        release.package.route_index.routes[0]
            .key_derive_operation_classes
            .push("unexpected.sign".into());
        let error = validate_release_authority(entry, &release.package)
            .unwrap_err()
            .to_string();
        assert!(error.contains("authority differs"), "{error}");
    }

    fn near_catalog_entry(
        commit: &'static str,
        release_tag: &'static str,
        archive: &'static str,
        expected_hash: Option<&'static str>,
    ) -> PreinstalledPetal {
        PreinstalledPetal {
            name: "near-intents",
            repository: "https://github.com/bloom-directory/bloom-petal-near",
            commit,
            release_tag,
            archive,
            expected_hash,
            archive_sha256: "2222222222222222222222222222222222222222222222222222222222222222",
            tooling_commit: "3333333333333333333333333333333333333333",
            petal_abi: "bloom.petal-host/triad-compatible-nonauthority-v1",
            default_eligible: true,
            lineage_id: None,
            release_sequence: 0,
            predecessor_package_hashes: &[],
            authority_routes: &[],
        }
    }

    fn near_release_manifest(
        entry: &PreinstalledPetal,
        package_hash: &str,
    ) -> PetalReleaseManifest {
        PetalReleaseManifest {
            schema: "bloom.petal.release.v1".into(),
            petal_name: entry.name.into(),
            source_repository: format!("bloom-directory/{NEAR_REPO}"),
            source_commit: entry.commit.into(),
            release_tag: entry.release_tag.into(),
            archive: entry.archive.into(),
            archive_sha256: "2".repeat(64),
            package_hash: package_hash.into(),
            tooling_repository: "bloom-directory/petal".into(),
            tooling_commit: "3".repeat(40),
        }
    }

    /// A home whose `near-intents` owner came from `repo` at `commit`, matching
    /// what a real catalogued install of that release would have recorded.
    fn near_home_with_installed(
        package: &PreparedPetalPackage,
        repo: &str,
        commit: &str,
        source: Option<PetalSourceProvenance>,
    ) -> (TempDir, HomeDir, Daemon) {
        let home = tempfile::tempdir().unwrap();
        let home_dir = HomeDir::at(home.path());
        home_dir.ensure().unwrap();
        let config = bloom_proto::Config::local_default();
        config.save(&home_dir.config_path()).unwrap();
        let daemon = Daemon::from_home(home_dir.clone()).unwrap();

        let provenance = source.unwrap_or_else(|| PetalSourceProvenance {
            source_kind: "github".into(),
            url: format!("https://github.com/bloom-directory/{repo}"),
            owner: "bloom-directory".into(),
            repo: repo.into(),
            requested_ref: "v0.1.0".into(),
            resolved_commit: commit.into(),
            selected_tag: Some("v0.1.0".into()),
            package_hash: package.hash.clone(),
        });
        daemon
            .petals
            .store()
            .install_prepared_petal_package_with_source(package.clone(), Some(provenance))
            .unwrap();
        (home, home_dir, daemon)
    }

    // Provisioning fixtures model an installer catalog already loaded by the
    // executing daemon. Approval signatures are outside this installer test.
    fn load_successor_catalog(daemon: &mut Daemon, hash: &str) {
        load_successor_catalog_with_predecessor(daemon, hash, None);
    }

    fn load_successor_catalog_with_predecessor(
        daemon: &mut Daemon,
        hash: &str,
        predecessor: Option<&str>,
    ) {
        use bloom_broker_api::{
            Base64UrlBytes, DecimalU64, Digest32, PetalLineageMembership, ProvenanceCatalog,
            ProvenanceOperationClass, ProvenanceRecord, ProvenanceSubject, Token,
        };
        let record = ProvenanceRecord {
            subject: ProvenanceSubject::Petal {
                package_hash: Digest32::new(hash.to_owned()).unwrap(),
                route: "hello.txt".into(),
            },
            publisher: Token::new("test-publisher").unwrap(),
            petal_lineage: Some(PetalLineageMembership {
                lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                release_sequence: DecimalU64::new(2),
                predecessor_package_hashes: vec![],
                controller_key_id: Token::new("test-controller").unwrap(),
                controller_signature: Base64UrlBytes::from_bytes(&[1; 64]),
                active: true,
            }),
            operation_classes: vec![ProvenanceOperationClass {
                operation_class: Token::new("petal.run").unwrap(),
                fee_asset: None,
            }],
            installer_key_id: Token::new("test-installer").unwrap(),
            installer_signature: Base64UrlBytes::from_bytes(&[2; 64]),
        };
        let mut records = vec![record];
        if let Some(hash) = predecessor {
            let digest = Digest32::new(hash.to_owned()).unwrap();
            let mut previous = records[0].clone();
            previous.subject = ProvenanceSubject::Petal {
                package_hash: digest.clone(),
                route: "hello.txt".into(),
            };
            let lineage = previous.petal_lineage.as_mut().unwrap();
            lineage.active = false;
            lineage.release_sequence = DecimalU64::new(1);
            records[0]
                .petal_lineage
                .as_mut()
                .unwrap()
                .predecessor_package_hashes
                .push(digest);
            records.push(previous);
        }
        daemon.petals = daemon
            .petals
            .clone()
            .with_provenance_catalog(Some(ProvenanceCatalog {
                schema: "bloom.provenance-catalog.1".into(),
                records,
            }));
    }

    fn installed_owner(daemon: &Daemon) -> Option<String> {
        daemon
            .petals
            .store()
            .resolve_petal_owner("near-intents")
            .unwrap()
    }

    #[test]
    fn catalogued_near_install_updates_to_pinned_release_then_serves_idempotently() {
        let old = build_near_release("v0.1.0");
        let new = build_near_release("v0.1.1");
        assert_ne!(
            old.package.hash, new.package.hash,
            "the two releases must be distinguishable packages"
        );

        let (home, home_dir, mut daemon) =
            near_home_with_installed(&old.package, NEAR_REPO, NEAR_OLD_COMMIT, None);
        load_successor_catalog(&mut daemon, &new.package.hash);
        assert_eq!(
            installed_owner(&daemon).as_deref(),
            Some(&*old.package.hash)
        );

        let new_hash: &'static str = Box::leak(new.package.hash.clone().into_boxed_str());
        let entry = near_catalog_entry(
            NEAR_NEW_COMMIT,
            "v0.1.1",
            "near-intents-v0.1.1.petal.tar.gz",
            Some(new_hash),
        );
        let acquisitions = std::cell::Cell::new(0usize);

        let ready = ensure_preinstalled_petals_with(
            &daemon,
            &["near-intents"],
            |name| (name == "near-intents").then_some(entry),
            |daemon, entry| {
                acquisitions.set(acquisitions.get() + 1);
                // Nothing has been uninstalled: the previous release is still
                // the authoritative owner while the new one is acquired.
                assert_eq!(installed_owner(daemon).as_deref(), Some(&*old.package.hash));
                install_prebuilt_petal_archive(
                    daemon,
                    entry,
                    &near_release_manifest(entry, new_hash),
                    new.archive.path(),
                )
            },
        )
        .unwrap();

        assert_eq!(ready, vec!["near-intents".to_string()]);
        assert_eq!(acquisitions.get(), 1);
        assert_eq!(installed_owner(&daemon).as_deref(), Some(new_hash));
        let meta = daemon.petals.store().load_meta(new_hash).unwrap();
        assert_eq!(
            meta.source.as_ref().unwrap().resolved_commit,
            NEAR_NEW_COMMIT
        );
        assert_eq!(
            meta.source.as_ref().unwrap().selected_tag.as_deref(),
            Some("v0.1.1")
        );
        // The swap was an owner-record rename, not an uninstall: the previous
        // package data is still on disk for in-flight readers.
        assert!(
            daemon.petals.store().contains_package(&old.package.hash),
            "the replaced package must survive the atomic owner swap"
        );

        drop(daemon);

        // `bloom serve` re-opens the home and provisions again before serving.
        let serve_daemon = Daemon::from_home(home_dir.clone()).unwrap();
        let ready = ensure_preinstalled_petals_with(
            &serve_daemon,
            &["near-intents"],
            |name| (name == "near-intents").then_some(entry),
            |_, _| panic!("a current installation must not be re-acquired"),
        )
        .unwrap();
        assert_eq!(ready, vec!["near-intents".to_string()]);
        assert_eq!(acquisitions.get(), 1);
        assert_eq!(installed_owner(&serve_daemon).as_deref(), Some(new_hash));

        let rt = tokio::runtime::Runtime::new().unwrap();
        let body = rt
            .block_on(
                serve_daemon
                    .vfs
                    .list(&VfsPath::parse("/petals/near-intents/wallets").unwrap()),
            )
            .unwrap();
        assert!(body.is_empty());

        // A third run over the same home changes nothing.
        let ready = ensure_preinstalled_petals_with(
            &serve_daemon,
            &["near-intents"],
            |name| (name == "near-intents").then_some(entry),
            |_, _| panic!("provisioning must be idempotent"),
        )
        .unwrap();
        assert_eq!(ready, vec!["near-intents".to_string()]);
        assert_eq!(installed_owner(&serve_daemon).as_deref(), Some(new_hash));
        drop(home);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn background_acquisition_keeps_ipc_readable_and_cannot_overwrite_manual_install() {
        use crate::petal_provisioning::{ProvisioningOutcome, provision_with};
        use bloom_daemon::ipc::{IpcClient, IpcServer};
        let old = build_near_release("old");
        let pending = build_near_release("pending");
        let manual = build_near_release("manual");
        let (_home, _, mut daemon) =
            near_home_with_installed(&old.package, NEAR_REPO, NEAR_OLD_COMMIT, None);
        load_successor_catalog(&mut daemon, &pending.package.hash);
        let entry = near_catalog_entry(NEAR_NEW_COMMIT, "v0.1.1", "near.tar.gz", None);
        let server =
            IpcServer::new(daemon.vfs.clone(), "test", vec![]).with_petals(daemon.petals.clone());
        let context = server.petal_operation_context();
        let socket_dir = tempfile::tempdir().unwrap();
        let socket = socket_dir.path().join("run/bloom.sock");
        let serving_socket = socket.clone();
        let serving = server.clone();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let ready_tx = std::sync::Mutex::new(Some(ready_tx));
        let serving = serving.with_ready_callback(std::sync::Arc::new(move || {
            ready_tx.lock().unwrap().take().unwrap().send(()).unwrap();
        }));
        let server_task =
            tokio::spawn(async move { serving.serve(&serving_socket).await.unwrap() });
        ready_rx.await.unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let started_tx = std::sync::Mutex::new(Some(started_tx));
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let provisioning_daemon = daemon.clone();
        let worker = tokio::task::spawn_blocking(move || {
            provision_with(
                &provisioning_daemon,
                &context,
                &["near-intents"],
                |_| Some(entry),
                |daemon, entry, _| {
                    started_tx.lock().unwrap().take().unwrap().send(()).unwrap();
                    release_rx
                        .recv_timeout(std::time::Duration::from_secs(10))
                        .unwrap();
                    prepare_prebuilt_petal_archive(
                        daemon,
                        entry,
                        &near_release_manifest(entry, &pending.package.hash),
                        pending.archive.path(),
                    )
                },
            )
        });
        started_rx.await.unwrap();
        let client = IpcClient::new(&socket);
        let version = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.call("version", serde_json::Value::Null),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(version, "test");
        let body = daemon
            .vfs
            .list(&VfsPath::parse("/petals/near-intents/wallets").unwrap())
            .await
            .unwrap();
        assert!(body.is_empty());
        let manual_tar = tempfile::NamedTempFile::new().unwrap();
        manual
            .package
            .write_petal_tar(manual_tar.reopen().unwrap())
            .unwrap();
        let installed = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.call(
                "petals.install",
                serde_json::json!({"path": manual_tar.path()}),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(installed["hash"], manual.package.hash);
        release_tx.send(()).unwrap();
        let results = worker.await.unwrap();
        assert!(
            matches!(&results[0].outcome, ProvisioningOutcome::Failed(message) if message.contains("owner changed")),
            "{results:?}"
        );
        assert_eq!(
            installed_owner(&daemon).as_deref(),
            Some(manual.package.hash.as_str())
        );
        server.trigger_shutdown();
        tokio::time::timeout(std::time::Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap();
    }

    /// A release file curl cannot fetch is marked as a failed download,
    /// which provisioning finds under the context it adds.
    #[test]
    fn a_failed_curl_download_is_marked_for_retry() {
        let output = tempfile::NamedTempFile::new().unwrap();
        let error = curl_download(
            "http://127.0.0.1:9/petal-release.json",
            output.path(),
            &bloom_daemon::ipc::IpcOperationContext::detached(),
        )
        .context("download default enso")
        .unwrap_err();
        assert!(
            error.downcast_ref::<DownloadFailed>().is_some(),
            "{error:#}"
        );
        assert!(
            format!("{error:#}").starts_with(
                "download default enso: download http://127.0.0.1:9/petal-release.json: curl failed:"
            ),
            "{error:#}"
        );
    }

    #[test]
    fn provisioning_attempts_each_entry_once_and_retries_only_on_next_pass() {
        use crate::petal_provisioning::{ProvisioningOutcome, provision_with};
        let old = build_near_release("old");
        let next = build_near_release("new");
        let (_home, _, mut daemon) =
            near_home_with_installed(&old.package, NEAR_REPO, NEAR_OLD_COMMIT, None);
        load_successor_catalog(&mut daemon, &next.package.hash);
        let entry = near_catalog_entry(NEAR_NEW_COMMIT, "v0.1.1", "near.tar.gz", None);
        let context = bloom_daemon::ipc::IpcOperationContext::detached();
        let calls = std::cell::Cell::new(0);
        let results = provision_with(
            &daemon,
            &context,
            &["offline", "near-intents"],
            |name| {
                Some(PreinstalledPetal {
                    name: if name == "offline" {
                        "offline"
                    } else {
                        "near-intents"
                    },
                    ..entry
                })
            },
            |daemon, entry, _| {
                calls.set(calls.get() + 1);
                if entry.name == "offline" {
                    bail!("offline fixture");
                }
                prepare_prebuilt_petal_archive(
                    daemon,
                    entry,
                    &near_release_manifest(entry, &next.package.hash),
                    next.archive.path(),
                )
            },
        );
        assert_eq!(calls.get(), 2);
        assert!(
            matches!(&results[0].outcome, ProvisioningOutcome::Failed(message) if message.contains("offline"))
        );
        // The fixture replaces an older installed release.
        assert_eq!(results[1].outcome, ProvisioningOutcome::Updated);
        let results = provision_with(
            &daemon,
            &context,
            &["near-intents"],
            |_| Some(entry),
            |_, _, _| panic!("current package must not be acquired again"),
        );
        assert_eq!(results[0].outcome, ProvisioningOutcome::Current);
    }

    #[tokio::test]
    async fn acquisition_command_cancels_and_times_out_without_waiting_for_child() {
        let context = bloom_daemon::ipc::IpcOperationContext::detached();
        let cancellation = context.clone();
        let child = tokio::task::spawn_blocking(move || {
            run_bounded_command(
                Command::new("sh").args(["-c", "sleep 30"]),
                Some(&context),
                std::time::Duration::from_secs(60),
            )
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        cancellation.cancel();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), child)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        let timed_out = tokio::task::spawn_blocking(|| {
            run_bounded_command(
                Command::new("sh").args(["-c", "sleep 30"]),
                None,
                std::time::Duration::from_millis(30),
            )
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), timed_out)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
    }

    #[test]
    fn failed_replacement_verification_leaves_the_previous_owner_active() {
        let old = build_near_release("v0.1.0");
        let new = build_near_release("v0.1.1");
        let (_home, _home_dir, daemon) =
            near_home_with_installed(&old.package, NEAR_REPO, NEAR_OLD_COMMIT, None);

        let new_hash: &'static str = Box::leak(new.package.hash.clone().into_boxed_str());
        let entry = near_catalog_entry(
            NEAR_NEW_COMMIT,
            "v0.1.1",
            "near-intents-v0.1.1.petal.tar.gz",
            Some(new_hash),
        );

        // The downloaded archive does not carry the pinned package hash.
        let err = ensure_preinstalled_petals_with(
            &daemon,
            &["near-intents"],
            |name| (name == "near-intents").then_some(entry),
            |daemon, entry| {
                install_prebuilt_petal_archive(
                    daemon,
                    entry,
                    &near_release_manifest(entry, new_hash),
                    old.archive.path(),
                )
            },
        )
        .unwrap_err();
        let err = format!("{err:#}");
        assert!(
            err.contains("does not match release manifest hash"),
            "{err}"
        );
        assert!(
            err.contains("update pre-installed Petal near-intents"),
            "{err}"
        );

        assert_eq!(
            installed_owner(&daemon).as_deref(),
            Some(&*old.package.hash)
        );
        let meta = daemon.petals.store().load_meta(&old.package.hash).unwrap();
        assert_eq!(
            meta.source.as_ref().unwrap().resolved_commit,
            NEAR_OLD_COMMIT
        );
        assert!(!daemon.petals.store().contains_package(new_hash));
    }

    #[test]
    fn replacement_refuses_untrusted_repository_and_provenance_free_ownership() {
        let old = build_near_release("v0.1.0");
        let new_hash: &'static str =
            Box::leak(build_near_release("v0.1.1").package.hash.into_boxed_str());
        let entry = near_catalog_entry(
            NEAR_NEW_COMMIT,
            "v0.1.1",
            "near-intents-v0.1.1.petal.tar.gz",
            Some(new_hash),
        );

        // Installed from a different repository under the same Petal name.
        let (_fork_home, _fork_home_dir, fork_daemon) =
            near_home_with_installed(&old.package, "bloom-petal-near-fork", NEAR_OLD_COMMIT, None);
        let err = ensure_preinstalled_petals_with(
            &fork_daemon,
            &["near-intents"],
            |name| (name == "near-intents").then_some(entry),
            |_, _| panic!("an untrusted installation must never be replaced"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("will not overwrite it automatically"), "{err}");
        assert!(err.contains("bloom-petal-near-fork"), "{err}");
        assert_eq!(
            installed_owner(&fork_daemon).as_deref(),
            Some(&*old.package.hash)
        );

        // Installed manually, with no source provenance at all.
        let manual_home = tempfile::tempdir().unwrap();
        let manual_home_dir = HomeDir::at(manual_home.path());
        manual_home_dir.ensure().unwrap();
        let config = bloom_proto::Config::local_default();
        config.save(&manual_home_dir.config_path()).unwrap();
        let manual_daemon = Daemon::from_home(manual_home_dir).unwrap();
        manual_daemon
            .petals
            .store()
            .install_prepared_petal_package(old.package.clone())
            .unwrap();

        let err = ensure_preinstalled_petals_with(
            &manual_daemon,
            &["near-intents"],
            |name| (name == "near-intents").then_some(entry),
            |_, _| panic!("a manually sourced installation must never be replaced"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("without source provenance"), "{err}");
        assert_eq!(
            installed_owner(&manual_daemon).as_deref(),
            Some(&*old.package.hash)
        );
    }

    #[test]
    fn provenance_free_install_recognizes_pinned_and_predecessor_hashes() {
        let old = build_near_release("v0.1.0");
        let old_hash: &'static str = Box::leak(old.package.hash.clone().into_boxed_str());
        let home = tempfile::tempdir().unwrap();
        let home_dir = HomeDir::at(home.path());
        home_dir.ensure().unwrap();
        bloom_proto::Config::local_default()
            .save(&home_dir.config_path())
            .unwrap();
        let daemon = Daemon::from_home(home_dir).unwrap();
        daemon
            .petals
            .store()
            .install_prepared_petal_package(old.package.clone())
            .unwrap();
        let meta = daemon.petals.store().load_meta(old_hash).unwrap();
        assert!(meta.source.is_none());

        let pinned = near_catalog_entry(NEAR_OLD_COMMIT, "v0.1.0", "near.tar.gz", Some(old_hash));
        let ready = ensure_preinstalled_petals_with(
            &daemon,
            &["near-intents"],
            |_| Some(pinned),
            |_, _| panic!("the pinned package is already installed"),
        )
        .unwrap();
        assert_eq!(ready, ["near-intents"]);

        let mut successor = near_catalog_entry(
            NEAR_NEW_COMMIT,
            "v0.1.1",
            "near.tar.gz",
            Some("1111111111111111111111111111111111111111111111111111111111111111"),
        );
        // Only the release's explicit predecessor list authorizes replacement.
        assert!(classify_existing_preinstalled(&successor, &meta).is_err());
        successor.predecessor_package_hashes = Box::leak(Box::new([old_hash]));
        assert_eq!(
            classify_existing_preinstalled(&successor, &meta).unwrap(),
            PreinstalledState::CataloguedPredecessor {
                installed_hash: old_hash.into()
            }
        );
        // A recognized predecessor is still not the requested final release.
        assert!(validate_existing_preinstalled(&successor, &meta).is_err());
    }

    #[test]
    fn provenance_free_predecessor_upgrades_atomically_and_preserves_private_state() {
        use bloom_petals::private_store::PrivateStore;
        let old = build_near_release("v0.1.0");
        let new = build_near_release("v0.1.1");
        let old_hash: &'static str = Box::leak(old.package.hash.clone().into_boxed_str());
        let new_hash: &'static str = Box::leak(new.package.hash.clone().into_boxed_str());
        let home = tempfile::tempdir().unwrap();
        let home_dir = HomeDir::at(home.path());
        home_dir.ensure().unwrap();
        bloom_proto::Config::local_default()
            .save(&home_dir.config_path())
            .unwrap();
        let mut daemon = Daemon::from_home(home_dir.clone()).unwrap();
        daemon
            .petals
            .store()
            .install_prepared_petal_package(old.package.clone())
            .unwrap();
        load_successor_catalog_with_predecessor(&mut daemon, new_hash, Some(old_hash));
        let shared = PrivateStore::open(daemon.petals.store().private_data_root()).unwrap();
        shared
            .put(old_hash, "settings/value", b"shared-fixture", false)
            .unwrap();
        let account = PrivateStore::open_account(
            daemon.petals.store().private_account_data_root(),
            "alice",
            0,
        )
        .unwrap();
        account
            .put(
                old_hash,
                "secrets/fixture",
                b"disposable-test-credential",
                true,
            )
            .unwrap();
        let mut entry =
            near_catalog_entry(NEAR_NEW_COMMIT, "v0.1.1", "near.tar.gz", Some(new_hash));
        entry.predecessor_package_hashes = Box::leak(Box::new([old_hash]));
        let context = bloom_daemon::ipc::IpcOperationContext::detached();
        let failed = crate::petal_provisioning::provision_with(
            &daemon,
            &context,
            &["near-intents"],
            |_| Some(entry),
            |_, _, _| bail!("offline fixture"),
        );
        assert!(matches!(
            &failed[0].outcome,
            crate::petal_provisioning::ProvisioningOutcome::Failed(_)
        ));
        assert_eq!(installed_owner(&daemon).as_deref(), Some(old_hash));
        let results = crate::petal_provisioning::provision_with(
            &daemon,
            &context,
            &["near-intents"],
            |_| Some(entry),
            |daemon, entry, _| {
                assert_eq!(installed_owner(daemon).as_deref(), Some(old_hash));
                prepare_prebuilt_petal_archive(
                    daemon,
                    entry,
                    &near_release_manifest(entry, new_hash),
                    new.archive.path(),
                )
            },
        );
        assert_eq!(
            results[0].outcome,
            crate::petal_provisioning::ProvisioningOutcome::Updated
        );
        assert_eq!(installed_owner(&daemon).as_deref(), Some(new_hash));
        assert_eq!(
            shared.get(new_hash, "settings/value").unwrap(),
            b"shared-fixture"
        );
        assert_eq!(
            account.get(new_hash, "secrets/fixture").unwrap(),
            b"disposable-test-credential"
        );
        let meta = daemon.petals.store().load_meta(new_hash).unwrap();
        assert_eq!(meta.replaced.as_deref(), Some(old_hash));
        // A policy approved for the replaced release is recognised as one
        // Bloom updated, not one the owner removed the Petal from.
        assert!(
            crate::default_policy::earlier_releases(&daemon, "near-intents", new_hash)
                .contains(&bloom_broker_api::Digest32::new(old_hash.to_owned()).unwrap())
        );
        assert_eq!(
            meta.source.as_ref().unwrap().resolved_commit,
            NEAR_NEW_COMMIT
        );
        drop(daemon);
        let daemon = Daemon::from_home(home_dir).unwrap();
        let again = crate::petal_provisioning::provision_with(
            &daemon,
            &context,
            &["near-intents"],
            |_| Some(entry),
            |_, _, _| panic!("already current after restart"),
        );
        assert_eq!(
            again[0].outcome,
            crate::petal_provisioning::ProvisioningOutcome::Current
        );
    }

    #[test]
    fn prebuilt_archive_installs_without_running_source_build() {
        let source = tempfile::tempdir().unwrap();
        write_source_repo(
            &source,
            "bloom-petal-test-prebuilt",
            true,
            &BuildScript::Success,
            "prebuilt",
        )
        .unwrap();
        run_source_build(source.path()).unwrap();
        let package = PreparedPetalPackage::from_dir(source.path()).unwrap();
        let archive = tempfile::NamedTempFile::new().unwrap();
        {
            let mut encoder = flate2::write::GzEncoder::new(
                archive.reopen().unwrap(),
                flate2::Compression::best(),
            );
            package.write_petal_tar(&mut encoder).unwrap();
            encoder.finish().unwrap();
        }

        let home = tempfile::tempdir().unwrap();
        let daemon = Daemon::from_home(HomeDir::at(home.path())).unwrap();
        let entry = PreinstalledPetal {
            name: "demo",
            repository: "https://github.com/bloom-directory/bloom-petal-test-prebuilt",
            commit: "1111111111111111111111111111111111111111",
            release_tag: "v0.1.0",
            archive: "unused.petal.tar.gz",
            expected_hash: None,
            archive_sha256: "2222222222222222222222222222222222222222222222222222222222222222",
            tooling_commit: "3333333333333333333333333333333333333333",
            petal_abi: "bloom.petal-host/triad-compatible-nonauthority-v1",
            default_eligible: true,
            lineage_id: None,
            release_sequence: 0,
            predecessor_package_hashes: &[],
            authority_routes: &[],
        };
        let release = PetalReleaseManifest {
            schema: "bloom.petal.release.v1".into(),
            petal_name: entry.name.into(),
            source_repository: "bloom-directory/bloom-petal-test-prebuilt".into(),
            source_commit: entry.commit.into(),
            release_tag: entry.release_tag.into(),
            archive: entry.archive.into(),
            archive_sha256: "2".repeat(64),
            package_hash: package.hash.clone(),
            tooling_repository: "bloom-directory/petal".into(),
            tooling_commit: "3".repeat(40),
        };
        let installed =
            install_prebuilt_petal_archive(&daemon, &entry, &release, archive.path()).unwrap();
        assert_eq!(installed.meta.hash, package.hash);
        assert_eq!(installed.provenance.source_kind, "github");
        assert_eq!(installed.provenance.resolved_commit, entry.commit);
        assert_eq!(
            daemon.petals.store().list_petal_owners().unwrap(),
            vec![("demo".to_string(), package.hash)]
        );
    }

    #[test]
    fn source_build_captures_stdout_and_stderr_instead_of_inheriting_daemon_stdio() {
        let source = tempfile::tempdir().unwrap();
        write_source_repo(
            &source,
            "bloom-petal-test-output",
            true,
            &BuildScript::Output,
            "output",
        )
        .unwrap();

        let output = run_source_build(source.path()).unwrap();
        assert_eq!(output.stdout, b"{\"routes\": 95}\n");
        assert_eq!(output.stderr, b"build warning\n");
    }

    #[test]
    fn failed_source_build_retains_progress_and_both_output_streams() {
        let fixture = source_repo_fixture(SourceRepoOptions {
            repo: "bloom-petal-test-output-failure",
            tags: vec!["v0.1.0"],
            include_manifest: true,
            build_script: BuildScript::OutputFailure,
        })
        .unwrap();
        let repo = source_test_repo(fixture.bare.path(), "bloom-petal-test-output-failure");
        let home = tempfile::tempdir().unwrap();
        let home_dir = HomeDir::at(home.path());
        let daemon = Daemon::from_home(home_dir.clone()).unwrap();

        let error = install_github_source(&home_dir, &daemon, &repo, Some("v0.1.0")).unwrap_err();
        let failure = source_install_failure(&error).expect("structured source-build failure");
        assert!(
            failure
                .progress
                .iter()
                .any(|line| line == "Building source package...")
        );
        assert_eq!(failure.stdout, b"partial build output\n");
        assert_eq!(failure.stderr, b"build exploded\n");
        assert!(failure.message.contains("status exit status: 42"));
        assert!(failure.completion_progress.is_empty());
    }

    #[test]
    fn successful_build_retains_output_and_full_validation_error_chain() {
        let fixture = source_repo_fixture(SourceRepoOptions {
            repo: "bloom-petal-test-invalid-output",
            tags: vec!["v0.1.0"],
            include_manifest: true,
            build_script: BuildScript::InvalidOutput,
        })
        .unwrap();
        let repo = source_test_repo(fixture.bare.path(), "bloom-petal-test-invalid-output");
        let home = tempfile::tempdir().unwrap();
        let home_dir = HomeDir::at(home.path());
        let daemon = Daemon::from_home(home_dir.clone()).unwrap();

        let error = install_github_source(&home_dir, &daemon, &repo, Some("v0.1.0")).unwrap_err();
        let failure = source_install_failure(&error).expect("structured source-install failure");
        assert!(String::from_utf8_lossy(&failure.stdout).contains("invalid package generated"));
        assert!(
            String::from_utf8_lossy(&failure.stderr).contains("validation should explain this")
        );
        assert_eq!(failure.completion_progress, ["Validating Petal package..."]);
        assert!(failure.message.contains("validate generated Petal package"));
        assert!(
            failure.message.contains("invalid wasm"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn captured_build_stream_is_bounded_and_reports_omitted_bytes() {
        let input = vec![b'x'; SOURCE_BUILD_STREAM_LIMIT + 17];
        let output = capture_bounded_stream(
            std::io::Cursor::new(input),
            None,
            bloom_daemon::ipc::IpcOutputStream::Stdout,
        )
        .unwrap();
        assert!(output.starts_with(&vec![b'x'; SOURCE_BUILD_STREAM_LIMIT]));
        assert!(output.ends_with(b"[bloom: output truncated; 17 bytes omitted]\n"));
    }

    #[test]
    fn release_checksum_verification_is_name_bound_and_fail_closed() {
        let archive = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(archive.path(), b"petal archive").unwrap();
        let digest = hex::encode(Sha256::digest(b"petal archive"));
        let checksums = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            checksums.path(),
            format!(
                "{digest}  expected.petal.tar.gz\n{}  other\n",
                "0".repeat(64)
            ),
        )
        .unwrap();

        assert_eq!(
            verify_release_checksum(archive.path(), "expected.petal.tar.gz", checksums.path())
                .unwrap(),
            digest
        );
        let missing =
            verify_release_checksum(archive.path(), "missing.petal.tar.gz", checksums.path())
                .unwrap_err()
                .to_string();
        assert!(missing.contains("do not contain"), "{missing}");

        std::fs::write(archive.path(), b"tampered").unwrap();
        let mismatch =
            verify_release_checksum(archive.path(), "expected.petal.tar.gz", checksums.path())
                .unwrap_err()
                .to_string();
        assert!(mismatch.contains("verification failed"), "{mismatch}");
    }

    #[test]
    fn release_manifest_is_bound_to_catalog_source_and_artifact() {
        let entry = preinstalled_petal("near-intents").unwrap();
        let repo = parse_github_install_url(entry.repository).unwrap().unwrap();
        let mut manifest = PetalReleaseManifest {
            schema: "bloom.petal.release.v1".into(),
            petal_name: entry.name.into(),
            source_repository: format!("{}/{}", repo.owner, repo.repo),
            source_commit: entry.commit.into(),
            release_tag: entry.release_tag.into(),
            archive: entry.archive.into(),
            archive_sha256: entry.archive_sha256.into(),
            package_hash: entry.expected_hash.unwrap().into(),
            tooling_repository: "bloom-directory/petal".into(),
            tooling_commit: entry.tooling_commit.into(),
        };
        validate_release_manifest(entry, &repo, &manifest).unwrap();

        manifest.source_commit = "d".repeat(40);
        let mismatch = validate_release_manifest(entry, &repo, &manifest)
            .unwrap_err()
            .to_string();
        assert!(mismatch.contains("pinned catalog entry"), "{mismatch}");

        manifest.source_commit = entry.commit.into();
        manifest.package_hash = "b".repeat(64);
        let hash_mismatch = validate_release_manifest(entry, &repo, &manifest)
            .unwrap_err()
            .to_string();
        assert!(hash_mismatch.contains("package hash"), "{hash_mismatch}");

        manifest.package_hash = entry.expected_hash.unwrap().into();
        manifest.tooling_repository = "untrusted/petal".into();
        let untrusted = validate_release_manifest(entry, &repo, &manifest)
            .unwrap_err()
            .to_string();
        assert!(untrusted.contains("untrusted tooling"), "{untrusted}");
    }

    #[test]
    fn resolves_latest_semver_tag_by_default() {
        let fixture = git_fixture(&["v0.1.0", "v0.1.1"]).unwrap();
        let repo = test_repo();
        let resolved = resolve_ref(fixture.bare.path(), &repo, None).unwrap();
        assert_eq!(resolved.requested_ref, "v0.1.1");
        assert_eq!(resolved.selected_tag.as_deref(), Some("v0.1.1"));
        assert_eq!(resolved.commit, fixture.commits[1]);
    }

    #[test]
    fn resolves_explicit_tag_branch_and_sha() {
        let fixture = git_fixture(&["v0.1.0"]).unwrap();
        let repo = test_repo();

        let tag = resolve_ref(fixture.bare.path(), &repo, Some("v0.1.0")).unwrap();
        assert_eq!(tag.selected_tag.as_deref(), Some("v0.1.0"));
        assert_eq!(tag.commit, fixture.commits[0]);

        let branch = resolve_ref(fixture.bare.path(), &repo, Some("main")).unwrap();
        assert_eq!(branch.selected_tag, None);
        assert_eq!(branch.commit, fixture.commits[1]);

        let sha = resolve_ref(fixture.bare.path(), &repo, Some(&fixture.commits[0])).unwrap();
        assert_eq!(sha.selected_tag, None);
        assert_eq!(sha.commit, fixture.commits[0]);
    }

    #[test]
    fn resolves_explicit_branch_from_freshly_fetched_origin_ref() {
        let work = tempfile::tempdir().unwrap();
        let remote = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        test_git(Some(work.path()), &["init", "-b", "main"]).unwrap();
        test_git(
            Some(work.path()),
            &["config", "user.email", "test@example.com"],
        )
        .unwrap();
        test_git(Some(work.path()), &["config", "user.name", "Test User"]).unwrap();
        test_git(Some(remote.path()), &["init", "--bare"]).unwrap();
        let remote_path = remote.path().to_string_lossy().to_string();
        test_git(
            Some(work.path()),
            &["remote", "add", "origin", &remote_path],
        )
        .unwrap();

        std::fs::write(work.path().join("file.txt"), "one").unwrap();
        test_git(Some(work.path()), &["add", "file.txt"]).unwrap();
        test_git(Some(work.path()), &["commit", "-m", "one"]).unwrap();
        let first = test_git_stdout(Some(work.path()), &["rev-parse", "HEAD"])
            .unwrap()
            .trim()
            .to_string();
        test_git(Some(work.path()), &["push", "origin", "main"]).unwrap();

        let repo = source_test_repo(remote.path(), "bloom-petal-test-advancing");
        let home_dir = HomeDir::at(home.path());
        let cache = fetch_repo_cache(&home_dir, &repo).unwrap();
        assert_eq!(
            test_git_stdout(Some(&cache), &["rev-parse", "refs/heads/main"])
                .unwrap()
                .trim(),
            first
        );

        std::fs::write(work.path().join("file.txt"), "two").unwrap();
        test_git(Some(work.path()), &["commit", "-am", "two"]).unwrap();
        let second = test_git_stdout(Some(work.path()), &["rev-parse", "HEAD"])
            .unwrap()
            .trim()
            .to_string();
        test_git(Some(work.path()), &["push", "origin", "main"]).unwrap();

        let cache = fetch_repo_cache(&home_dir, &repo).unwrap();
        assert_eq!(
            test_git_stdout(Some(&cache), &["rev-parse", "refs/heads/main"])
                .unwrap()
                .trim(),
            first,
            "the bare clone's local branch demonstrates the stale-cache condition"
        );
        assert_eq!(
            test_git_stdout(Some(&cache), &["rev-parse", "refs/remotes/origin/main"])
                .unwrap()
                .trim(),
            second
        );

        let resolved = resolve_ref(&cache, &repo, Some("main")).unwrap();
        assert_eq!(resolved.commit, second);
    }

    #[test]
    fn explicit_unknown_ref_does_not_match_a_similarly_named_ref() {
        let fixture = git_fixture(&["v0.1.0"]).unwrap();
        let error = resolve_ref(fixture.bare.path(), &test_repo(), Some("mai"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("ref \"mai\" was not found"));
    }

    #[test]
    fn default_resolution_fails_without_semver_tags() {
        let fixture = git_fixture(&[]).unwrap();
        let repo = test_repo();
        let err = resolve_ref(fixture.bare.path(), &repo, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no SemVer tags found"));
        assert!(err.contains("pass --ref"));
    }

    #[test]
    fn source_install_from_local_bare_repo_uses_latest_tag_records_provenance_and_dispatches() {
        let fixture = source_repo_fixture(SourceRepoOptions {
            repo: "bloom-petal-test-latest",
            tags: vec!["v0.1.0", "v0.1.1"],
            include_manifest: true,
            build_script: BuildScript::Success,
        })
        .unwrap();
        let repo = source_test_repo(fixture.bare.path(), "bloom-petal-test-latest");
        let home = tempfile::tempdir().unwrap();
        let home_dir = HomeDir::at(home.path());
        let daemon = Daemon::from_home(home_dir.clone()).unwrap();

        let installed = install_github_source(&home_dir, &daemon, &repo, None).unwrap();

        assert_eq!(installed.provenance.selected_tag.as_deref(), Some("v0.1.1"));
        assert_eq!(installed.provenance.requested_ref, "v0.1.1");
        assert_eq!(installed.provenance.resolved_commit, fixture.commits[1]);
        assert_eq!(installed.index.petal_root, "demo");
        assert_eq!(installed.index.routes.len(), 1);
        let loaded = daemon
            .petals
            .store()
            .load_meta(&installed.result.hash)
            .unwrap();
        assert_eq!(loaded.source.as_ref(), Some(&installed.provenance));

        let rt = tokio::runtime::Runtime::new().unwrap();
        let body = rt
            .block_on(
                daemon
                    .vfs
                    .list(&VfsPath::parse("/petals/demo/wallets").unwrap()),
            )
            .unwrap();
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn source_build_output_streams_early_without_utf8_or_capture_truncation() {
        #[derive(Clone)]
        struct FixtureSourceInstaller {
            home: HomeDir,
            daemon: Daemon,
            repo: GitHubRepo,
        }

        impl bloom_daemon::ipc::PetalSourceInstallService for FixtureSourceInstaller {
            fn install_source(
                &self,
                _params: serde_json::Value,
                context: bloom_daemon::ipc::IpcOperationContext,
            ) -> Result<serde_json::Value, String> {
                let installed = install_github_source_streaming(
                    &self.home,
                    &self.daemon,
                    &self.repo,
                    Some("v0.1.0"),
                    &context,
                )
                .map_err(|error| error.to_string())?;
                Ok(serde_json::json!({
                    "build_stdout_b64": base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        &installed.build_stdout,
                    ),
                    "build_stderr_b64": base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        &installed.build_stderr,
                    ),
                }))
            }
        }

        let fixture = source_repo_fixture(SourceRepoOptions {
            repo: "bloom-petal-test-output-ipc",
            tags: vec!["v0.1.0"],
            include_manifest: true,
            build_script: BuildScript::StreamingBinaryOutput,
        })
        .unwrap();
        let home = tempfile::tempdir().unwrap();
        let home_dir = HomeDir::at(home.path());
        let daemon = Daemon::from_home(home_dir.clone()).unwrap();
        let installer = FixtureSourceInstaller {
            home: home_dir,
            daemon: daemon.clone(),
            repo: source_test_repo(fixture.bare.path(), "bloom-petal-test-output-ipc"),
        };
        let server = bloom_daemon::ipc::IpcServer::new(daemon.vfs.clone(), "0", vec![])
            .with_petals(daemon.petals.clone())
            .with_petal_source_installer(std::sync::Arc::new(installer));
        let socket_dir = tempfile::tempdir().unwrap();
        let socket = socket_dir.path().join("private-run/bloom.sock");
        let serving = server.clone();
        let serving_socket = socket.clone();
        let task = tokio::spawn(async move { serving.serve(&serving_socket).await.unwrap() });
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let (output_tx, mut output_rx) = tokio::sync::mpsc::unbounded_channel();
        let client = bloom_daemon::ipc::IpcClient::new(&socket);
        let call = tokio::spawn(async move {
            client
                .call_streaming(
                    "petals.install",
                    serde_json::json!({
                        "path": "https://github.com/bloom-directory/bloom-petal-test-output-ipc",
                        "ref": "v0.1.0",
                    }),
                    move |event| {
                        output_tx.send(event).map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "test output receiver closed",
                            )
                        })
                    },
                )
                .await
        });
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let marker = b"\xffbinary-start\n";
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !stdout.windows(marker.len()).any(|window| window == marker) {
                let event = output_rx.recv().await.expect("streaming output event");
                match event.stream {
                    bloom_daemon::ipc::IpcOutputStream::Stdout => {
                        stdout.extend_from_slice(&event.bytes)
                    }
                    bloom_daemon::ipc::IpcOutputStream::Stderr => {
                        stderr.extend_from_slice(&event.bytes)
                    }
                    bloom_daemon::ipc::IpcOutputStream::Data => {
                        panic!("source build emitted an IPC data stream")
                    }
                }
            }
        })
        .await
        .unwrap();
        assert!(
            !call.is_finished(),
            "the first build bytes must arrive while the build is still running"
        );

        let result = call.await.unwrap().unwrap();
        while let Ok(event) = output_rx.try_recv() {
            match event.stream {
                bloom_daemon::ipc::IpcOutputStream::Stdout => {
                    stdout.extend_from_slice(&event.bytes)
                }
                bloom_daemon::ipc::IpcOutputStream::Stderr => {
                    stderr.extend_from_slice(&event.bytes)
                }
                bloom_daemon::ipc::IpcOutputStream::Data => {
                    panic!("source build emitted an IPC data stream")
                }
            }
        }
        assert!(stdout.windows(marker.len()).any(|window| window == marker));
        assert!(stdout.len() > SOURCE_BUILD_STREAM_LIMIT);
        assert!(stderr.windows(2).any(|window| window == b"\xfew"));
        let retained = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            result.result["build_stdout_b64"].as_str().unwrap(),
        )
        .unwrap();
        assert!(retained.starts_with(marker));
        assert!(retained.len() < stdout.len());

        server.trigger_shutdown();
        tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn disconnect_cancels_a_blocked_source_build_without_installing() {
        #[derive(Clone)]
        struct BlockingFixtureInstaller {
            home: HomeDir,
            daemon: Daemon,
            repo: GitHubRepo,
            finished: std::sync::Arc<std::sync::atomic::AtomicBool>,
        }

        impl bloom_daemon::ipc::PetalSourceInstallService for BlockingFixtureInstaller {
            fn install_source(
                &self,
                _params: serde_json::Value,
                context: bloom_daemon::ipc::IpcOperationContext,
            ) -> Result<serde_json::Value, String> {
                let result = install_github_source_streaming(
                    &self.home,
                    &self.daemon,
                    &self.repo,
                    Some("v0.1.0"),
                    &context,
                )
                .map(|_| serde_json::json!({"installed": true}))
                .map_err(|error| error.to_string());
                self.finished
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                result
            }
        }

        let fixture = source_repo_fixture(SourceRepoOptions {
            repo: "bloom-petal-test-blocked-ipc",
            tags: vec!["v0.1.0"],
            include_manifest: true,
            build_script: BuildScript::BlockingOutput,
        })
        .unwrap();
        let home = tempfile::tempdir().unwrap();
        let home_dir = HomeDir::at(home.path());
        let daemon = Daemon::from_home(home_dir.clone()).unwrap();
        let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let installer = BlockingFixtureInstaller {
            home: home_dir,
            daemon: daemon.clone(),
            repo: source_test_repo(fixture.bare.path(), "bloom-petal-test-blocked-ipc"),
            finished: finished.clone(),
        };
        let server = bloom_daemon::ipc::IpcServer::new(daemon.vfs.clone(), "0", vec![])
            .with_petals(daemon.petals.clone())
            .with_petal_source_installer(std::sync::Arc::new(installer));
        let socket_dir = tempfile::tempdir().unwrap();
        let socket = socket_dir.path().join("private-run/bloom.sock");
        let serving = server.clone();
        let serving_socket = socket.clone();
        let server_task =
            tokio::spawn(async move { serving.serve(&serving_socket).await.unwrap() });
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let (output_tx, mut output_rx) = tokio::sync::mpsc::unbounded_channel();
        let client = bloom_daemon::ipc::IpcClient::new(&socket);
        let call = tokio::spawn(async move {
            client
                .call_streaming(
                    "petals.install",
                    serde_json::json!({
                        "path": "https://github.com/bloom-directory/bloom-petal-test-blocked-ipc",
                        "ref": "v0.1.0",
                    }),
                    move |event| {
                        output_tx.send(event).map_err(|_| {
                            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "receiver closed")
                        })
                    },
                )
                .await
        });
        let marker = b"blocking-build-start";
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let event = output_rx.recv().await.expect("build output event");
                if event
                    .bytes
                    .windows(marker.len())
                    .any(|window| window == marker)
                {
                    break;
                }
            }
        })
        .await
        .unwrap();
        call.abort();
        let _ = call.await;
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !finished.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            daemon
                .petals
                .store()
                .list_package_hashes()
                .unwrap()
                .is_empty()
        );

        server.trigger_shutdown();
        tokio::time::timeout(std::time::Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn source_install_honors_explicit_tag_and_sha_refs() {
        let fixture = source_repo_fixture(SourceRepoOptions {
            repo: "bloom-petal-test-ref",
            tags: vec!["v0.1.0", "v0.1.1"],
            include_manifest: true,
            build_script: BuildScript::Success,
        })
        .unwrap();
        let repo = source_test_repo(fixture.bare.path(), "bloom-petal-test-ref");

        let tag_home = tempfile::tempdir().unwrap();
        let tag_home_dir = HomeDir::at(tag_home.path());
        let tag_daemon = Daemon::from_home(tag_home_dir.clone()).unwrap();
        let tag_install =
            install_github_source(&tag_home_dir, &tag_daemon, &repo, Some("v0.1.0")).unwrap();
        assert_eq!(
            tag_install.provenance.selected_tag.as_deref(),
            Some("v0.1.0")
        );
        assert_eq!(tag_install.provenance.resolved_commit, fixture.commits[0]);

        let sha_home = tempfile::tempdir().unwrap();
        let sha_home_dir = HomeDir::at(sha_home.path());
        let sha_daemon = Daemon::from_home(sha_home_dir.clone()).unwrap();
        let sha_install =
            install_github_source(&sha_home_dir, &sha_daemon, &repo, Some(&fixture.commits[0]))
                .unwrap();
        assert_eq!(sha_install.provenance.selected_tag, None);
        assert_eq!(sha_install.provenance.requested_ref, fixture.commits[0]);
        assert_eq!(sha_install.provenance.resolved_commit, fixture.commits[0]);
    }

    #[test]
    fn source_install_rejects_invalid_endpoint_binding_before_installing_package() {
        let fixture = source_repo_fixture(SourceRepoOptions {
            repo: "bloom-petal-test-endpoint",
            tags: vec!["v0.1.0"],
            include_manifest: true,
            build_script: BuildScript::Success,
        })
        .unwrap();
        let repo = source_test_repo(fixture.bare.path(), "bloom-petal-test-endpoint");
        let home = tempfile::tempdir().unwrap();
        let home_dir = HomeDir::at(home.path());
        home_dir.ensure().unwrap();
        let mut config = bloom_proto::Config::local_default();
        config.petals.runtime.insert(
            "demo".into(),
            bloom_proto::config::PetalRuntimeConfig {
                endpoints: std::collections::BTreeMap::from([(
                    "undeclared".into(),
                    "https://example.com".into(),
                )]),
                values: Default::default(),
            },
        );
        config.save(&home_dir.config_path()).unwrap();
        let daemon = Daemon::from_home(home_dir.clone()).unwrap();

        let err = install_github_source(&home_dir, &daemon, &repo, None).unwrap_err();
        let err = format!("{err:#}");

        assert!(err.contains("endpoint override \"undeclared\" is not declared"));
        assert!(
            daemon
                .petals
                .store()
                .list_package_hashes()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn source_install_rejects_no_tags_missing_manifest_and_preserves_existing_state_on_build_failure()
     {
        let good = source_repo_fixture(SourceRepoOptions {
            repo: "bloom-petal-test-good",
            tags: vec!["v0.1.0"],
            include_manifest: true,
            build_script: BuildScript::Success,
        })
        .unwrap();
        let no_tags = source_repo_fixture(SourceRepoOptions {
            repo: "bloom-petal-test-no-tags",
            tags: vec![],
            include_manifest: true,
            build_script: BuildScript::Success,
        })
        .unwrap();
        let missing_manifest = source_repo_fixture(SourceRepoOptions {
            repo: "bloom-petal-test-missing-manifest",
            tags: vec!["v0.1.0"],
            include_manifest: false,
            build_script: BuildScript::Success,
        })
        .unwrap();
        let failing = source_repo_fixture(SourceRepoOptions {
            repo: "bloom-petal-test-failing",
            tags: vec!["v0.1.0"],
            include_manifest: true,
            build_script: BuildScript::Failure,
        })
        .unwrap();

        let home = tempfile::tempdir().unwrap();
        let home_dir = HomeDir::at(home.path());
        let daemon = Daemon::from_home(home_dir.clone()).unwrap();

        let good_install = install_github_source(
            &home_dir,
            &daemon,
            &source_test_repo(good.bare.path(), "bloom-petal-test-good"),
            None,
        )
        .unwrap();
        let before = daemon.petals.store().list_package_hashes().unwrap();
        assert_eq!(before, vec![good_install.result.hash.clone()]);

        let no_tag_err = install_github_source(
            &home_dir,
            &daemon,
            &source_test_repo(no_tags.bare.path(), "bloom-petal-test-no-tags"),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(no_tag_err.contains("no SemVer tags found"));

        let manifest_err = install_github_source(
            &home_dir,
            &daemon,
            &source_test_repo(
                missing_manifest.bare.path(),
                "bloom-petal-test-missing-manifest",
            ),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(manifest_err.contains("petal.toml"));

        let build_err = install_github_source(
            &home_dir,
            &daemon,
            &source_test_repo(failing.bare.path(), "bloom-petal-test-failing"),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(build_err.contains("build command failed"));

        let after = daemon.petals.store().list_package_hashes().unwrap();
        assert_eq!(after, before);
    }

    struct GitFixture {
        _work: TempDir,
        bare: TempDir,
        commits: Vec<String>,
    }

    fn git_fixture(tags: &[&str]) -> Result<GitFixture> {
        let work = tempfile::tempdir()?;
        let bare = tempfile::tempdir()?;
        test_git(Some(work.path()), &["init", "-b", "main"])?;
        test_git(
            Some(work.path()),
            &["config", "user.email", "test@example.com"],
        )?;
        test_git(Some(work.path()), &["config", "user.name", "Test User"])?;

        std::fs::write(work.path().join("file.txt"), "one")?;
        test_git(Some(work.path()), &["add", "file.txt"])?;
        test_git(Some(work.path()), &["commit", "-m", "one"])?;
        let first = test_git_stdout(Some(work.path()), &["rev-parse", "HEAD"])?;
        for tag in tags {
            if *tag == "v0.1.0" {
                test_git(Some(work.path()), &["tag", tag])?;
            }
        }

        std::fs::write(work.path().join("file.txt"), "two")?;
        test_git(Some(work.path()), &["commit", "-am", "two"])?;
        let second = test_git_stdout(Some(work.path()), &["rev-parse", "HEAD"])?;
        for tag in tags {
            if *tag != "v0.1.0" {
                test_git(Some(work.path()), &["tag", tag])?;
            }
        }

        test_git(Some(bare.path()), &["init", "--bare"])?;
        let bare_remote = bare.path().to_string_lossy().to_string();
        test_git(
            Some(work.path()),
            &["remote", "add", "origin", &bare_remote],
        )?;
        test_git(Some(work.path()), &["push", "--tags", "origin", "main"])?;

        Ok(GitFixture {
            _work: work,
            bare,
            commits: vec![first.trim().to_string(), second.trim().to_string()],
        })
    }

    fn test_repo() -> GitHubRepo {
        GitHubRepo {
            owner: "bloom-directory".to_string(),
            repo: "bloom-petal-test".to_string(),
            canonical_url: "https://github.com/bloom-directory/bloom-petal-test".to_string(),
            clone_url: "https://github.com/bloom-directory/bloom-petal-test.git".to_string(),
        }
    }

    struct SourceRepoOptions {
        repo: &'static str,
        tags: Vec<&'static str>,
        include_manifest: bool,
        build_script: BuildScript,
    }

    enum BuildScript {
        Success,
        Output,
        StreamingBinaryOutput,
        BlockingOutput,
        OutputFailure,
        InvalidOutput,
        Failure,
    }

    fn source_repo_fixture(options: SourceRepoOptions) -> Result<GitFixture> {
        let work = tempfile::tempdir()?;
        let bare = tempfile::tempdir()?;
        test_git(Some(work.path()), &["init", "-b", "main"])?;
        test_git(
            Some(work.path()),
            &["config", "user.email", "test@example.com"],
        )?;
        test_git(Some(work.path()), &["config", "user.name", "Test User"])?;

        write_source_repo(
            &work,
            options.repo,
            options.include_manifest,
            &options.build_script,
            "one",
        )?;
        test_git(Some(work.path()), &["add", "."])?;
        test_git(Some(work.path()), &["commit", "-m", "one"])?;
        let first = test_git_stdout(Some(work.path()), &["rev-parse", "HEAD"])?;
        for tag in &options.tags {
            if *tag == "v0.1.0" {
                test_git(Some(work.path()), &["tag", tag])?;
            }
        }

        std::fs::write(work.path().join("README.md"), b"# demo Petal\n")?;
        test_git(Some(work.path()), &["commit", "-am", "two"])?;
        let second = test_git_stdout(Some(work.path()), &["rev-parse", "HEAD"])?;
        for tag in &options.tags {
            if *tag != "v0.1.0" {
                test_git(Some(work.path()), &["tag", tag])?;
            }
        }

        test_git(Some(bare.path()), &["init", "--bare"])?;
        let bare_remote = bare.path().to_string_lossy().to_string();
        test_git(
            Some(work.path()),
            &["remote", "add", "origin", &bare_remote],
        )?;
        test_git(Some(work.path()), &["push", "--tags", "origin", "main"])?;

        Ok(GitFixture {
            _work: work,
            bare,
            commits: vec![first.trim().to_string(), second.trim().to_string()],
        })
    }

    fn write_source_repo(
        work: &TempDir,
        repo: &str,
        include_manifest: bool,
        build_script: &BuildScript,
        readme_suffix: &str,
    ) -> Result<()> {
        write_named_source_repo(
            work,
            repo,
            "demo",
            include_manifest,
            build_script,
            readme_suffix,
        )
    }

    fn write_named_source_repo(
        work: &TempDir,
        repo: &str,
        petal_name: &str,
        include_manifest: bool,
        build_script: &BuildScript,
        readme_suffix: &str,
    ) -> Result<()> {
        if include_manifest {
            let manifest = r#"schema = "bloom.petal.package.v1"
name = "PETAL_NAME"

[source]
kind = "github"
repository = "bloom-directory/REPO_NAME"

[build]
command = "scripts/build.sh"
outputs = ["petal/PETAL_NAME"]

[consent]
summary = "Demo app used by source install tests."
"#
            .replace("REPO_NAME", repo)
            .replace("PETAL_NAME", petal_name);
            std::fs::write(work.path().join("petal.toml"), manifest)?;
        }
        std::fs::write(
            work.path().join("README.md"),
            format!("# {petal_name} {readme_suffix}\n"),
        )?;
        std::fs::write(work.path().join("AGENTS.md"), b"# demo agents\n")?;
        std::fs::create_dir_all(work.path().join("components"))?;
        std::fs::write(
            work.path().join("components/route.wasm"),
            include_bytes!("../../bloom-petals/tests/fixtures/route_component_no_imports.wasm"),
        )?;
        std::fs::create_dir_all(work.path().join("scripts"))?;
        let script = match build_script {
            BuildScript::Success => format!(
                "#!/usr/bin/env bash\nset -euo pipefail\nmkdir -p petal/{petal_name}\ncp components/route.wasm petal/{petal_name}/hello.txt.wasm\n"
            ),
            BuildScript::Output => format!(
                "#!/usr/bin/env bash\nset -euo pipefail\necho '{{\"routes\": 95}}'\necho 'build warning' >&2\nmkdir -p petal/{petal_name}\ncp components/route.wasm petal/{petal_name}/hello.txt.wasm\n"
            ),
            BuildScript::StreamingBinaryOutput => format!(
                "#!/usr/bin/env bash\nset -euo pipefail\nprintf '\\377binary-start\\n'\nsleep 0.25\nhead -c 300000 /dev/zero | tr '\\000' x\nprintf '\\n'\nprintf '\\376warning\\n' >&2\nmkdir -p petal/{petal_name}\ncp components/route.wasm petal/{petal_name}/hello.txt.wasm\n"
            ),
            BuildScript::BlockingOutput => format!(
                "#!/usr/bin/env bash\nset -euo pipefail\necho 'blocking-build-start'\nsleep 30\nmkdir -p petal/{petal_name}\ncp components/route.wasm petal/{petal_name}/hello.txt.wasm\n"
            ),
            BuildScript::OutputFailure => "#!/usr/bin/env bash\nset -euo pipefail\necho 'partial build output'\necho 'build exploded' >&2\nexit 42\n".to_string(),
            BuildScript::InvalidOutput => format!(
                "#!/usr/bin/env bash\nset -euo pipefail\necho 'invalid package generated'\necho 'validation should explain this' >&2\nmkdir -p petal/{petal_name}\nprintf 'not wasm' > petal/{petal_name}/broken.wasm\n"
            ),
            BuildScript::Failure => "#!/usr/bin/env bash\nset -euo pipefail\nexit 42\n".to_string(),
        };
        let script_path = work.path().join("scripts/build.sh");
        std::fs::write(&script_path, script)?;
        make_executable(&script_path)?;
        Ok(())
    }

    #[cfg(unix)]
    fn make_executable(path: &Path) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(path)?.permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(path, permissions)?;
        Ok(())
    }

    #[cfg(not(unix))]
    fn make_executable(_path: &Path) -> Result<()> {
        Ok(())
    }

    fn source_test_repo(bare: &Path, repo: &str) -> GitHubRepo {
        GitHubRepo {
            owner: "bloom-directory".to_string(),
            repo: repo.to_string(),
            canonical_url: format!("https://github.com/bloom-directory/{repo}"),
            clone_url: bare.to_string_lossy().to_string(),
        }
    }

    fn test_git(cwd: Option<&Path>, args: &[&str]) -> Result<()> {
        let output = test_git_output(cwd, args)?;
        if output.status.success() {
            return Ok(());
        }
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )
    }

    fn test_git_stdout(cwd: Option<&Path>, args: &[&str]) -> Result<String> {
        let output = test_git_output(cwd, args)?;
        if !output.status.success() {
            bail!(
                "git {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    fn test_git_output(cwd: Option<&Path>, args: &[&str]) -> Result<std::process::Output> {
        let mut command = Command::new("git");
        if let Some(cwd) = cwd {
            command.current_dir(cwd);
        }
        command.args(args);
        command.output().context("spawn test git")
    }
}

//
// ContentView.swift
//
// Tab shell + status header. The lispers.net palette: green for EIDs and
// good news, red for RLOCs and trouble, blue for names.
//

import SwiftUI

extension Color {
    static let lispGreen = Color(red: 0.16, green: 0.55, blue: 0.16)
    static let lispDarkGreen = Color(red: 0.0, green: 0.35, blue: 0.0)
    static let lispRed = Color(red: 0.78, green: 0.12, blue: 0.12)
    static let lispBlue = Color(red: 0.20, green: 0.40, blue: 0.95)
    // Geo-coordinates (matches lisp-sc's xterm-208 orange, #ff8700).
    static let lispOrange = Color(red: 1.0, green: 0.529, blue: 0.0)
    // Slightly darker than the default row separator (but not heavy).
    static let lispSeparator = Color.gray.opacity(0.55)
}

struct ContentView: View {
    @EnvironmentObject var engine: LispEngine
    @EnvironmentObject var config: LispConfig
    @EnvironmentObject var tunnel: TunnelManager
    @EnvironmentObject var ping: PingService
    @EnvironmentObject var router: TabRouter

    // App version string — canonical value lives in Core (AppInfo.version, bump there).
    static let version = AppInfo.version

    var body: some View {
        GeometryReader { geo in
            Group {
            if Device.isDuo {
                // Duo tab pill placement, driven by whether the camera/status cluster carves out a
                // SIDE lane (safe-area inset on the left or right edge):
                //  • SIDE LANE present (both landscapes, AND outer portrait where the cluster sits in
                //    a top-right strip) — the pill lives IN that lane, following the camera to
                //    whichever edge it's on, so it never covers content. Like Mail on the Duo.
                //  • NO side lane (unfolded inner portrait: cluster is on TOP) — nowhere to tuck it,
                //    so the pill FLOATS on the right edge OVERLAPPING the content, vertically
                //    centered, like Mail's compose button.
                let leadLane = geo.safeAreaInsets.leading
                let trailLane = geo.safeAreaInsets.trailing
                let notchOnLeading = leadLane > trailLane
                let laneWidth = max(leadLane, trailLane)
                let hasSideLane = laneWidth > 40
                let pillAlignment: Alignment = hasSideLane ? (notchOnLeading ? .leading : .trailing)
                                                           : .top
                // Which END of the lane the camera/status cluster occupies. Safe-area insets are
                // IDENTICAL for the two landscape rotations, so insets alone can't tell camera-top
                // from camera-bottom; screen SIZE distinguishes the small OUTER display (<=678pt
                // long edge) from the unfolded inner screen (~951pt). The camera is at the BOTTOM
                // of the lane only on the OUTER screen in LANDSCAPE with a trailing lane (the
                // physical top-right corner rotates to bottom-right there). Outer PORTRAIT keeps a
                // trailing lane too but with the camera at the TOP — hence the isLandscape guard.
                let isLandscape = geo.size.width > geo.size.height
                let fullLongEdge = max(geo.size.width + leadLane + trailLane,
                                       geo.size.height + geo.safeAreaInsets.top + geo.safeAreaInsets.bottom)
                let isOuterScreen = fullLongEdge < 800
                let cameraAtBottom = isOuterScreen && isLandscape && !notchOnLeading
                // Clearance from the camera END of the lane. On this device the cluster stacks the
                // Dynamic Island, any Live Activity, the location arrow, time and signal into a tall
                // block (~200pt) whose height is NOT exposed via safe-area insets, so the pill can't
                // be centered and still clear it. Reserve a big fixed gap on the camera side (capped
                // so it always fits the short outer-landscape lane) and center the pill in whatever
                // remains — which pushes it toward the far end when the lane is short.
                // The version footer sits at the BOTTOM of the content column, so always keep the
                // pill clear of that strip too. When the camera is at the bottom its (larger)
                // reserve already covers the footer; otherwise reserve the footer height at the
                // bottom and the camera gap at the top.
                let footerReserve: CGFloat = 80
                let laneHeight = geo.size.height + geo.safeAreaInsets.bottom
                // Folded (outer) PORTRAIT stacks the Dynamic Island + Live Activity + status into a
                // taller block than any other side-lane state, so the pill needs extra top clearance
                // there to get the same comfortable gap the (approved) unfolded screens already have.
                // Every other state keeps the 225 reserve the unfolded screens use — unchanged.
                let foldedPortrait = isOuterScreen && !isLandscape
                let desiredReserve: CGFloat = foldedPortrait ? 285 : 225
                // Symmetric reserves: the CAMERA end gets camReserve (capped so the pill always fits),
                // the FAR end gets footerReserve. This way the pill sits the same distance from its
                // camera whether the camera is at the top or the bottom of the lane.
                let camReserve: CGFloat = min(desiredReserve, max(16, laneHeight - 292 - footerReserve))
                contentStack
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .ignoresSafeArea(.container, edges: .bottom)
                    .overlay(alignment: pillAlignment) {
                        if hasSideLane {
                            // Flexible spacers center the pill in the lane; the spacer on the
                            // CAMERA end holds camReserve so the pill clears the camera cluster,
                            // dropping (camera at top) or lifting (camera at bottom) only as much
                            // as needed when the lane is too short to true-center.
                            VStack(spacing: 0) {
                                Spacer(minLength: cameraAtBottom ? footerReserve : camReserve)
                                verticalTabBar()
                                Spacer(minLength: cameraAtBottom ? camReserve : footerReserve)
                            }
                            .frame(width: laneWidth)
                            .frame(maxHeight: .infinity)
                            // Nudge ~5pt toward content so the pill lines up under the camera/wifi.
                            .offset(x: notchOnLeading ? -(laneWidth - 5) : (laneWidth - 5))
                        } else {
                            // No side lane (unfolded inner portrait): the Dynamic Island, any Live
                            // Activity, and the location/time/wifi indicators fill the CENTER-RIGHT
                            // of the top row, so a centered pill runs under them and hides the last
                            // tab (xTR). Lay the pill out HORIZONTALLY and tuck it into the empty
                            // TOP-LEFT instead, level with the status row.
                            horizontalTabBar()
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.leading, 28)
                                .offset(y: -geo.safeAreaInsets.top + 24)
                        }
                    }
            } else {
                // Other iPhones: a horizontal pill BAR pinned at the bottom, in BOTH portrait
                // and landscape (like a tab bar). Content keeps the full width above it; the
                // VStack stays within the safe area so the pill clears the home indicator.
                VStack(spacing: 0) {
                    tabs
                    versionFooter
                        .padding(.top, 2)
                        .padding(.bottom, 6)
                    horizontalTabBar()
                        .padding(.bottom, 6)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            }
            // Opened via the lispxtr:// scheme (the PING / gaapchat "Open" button) — land
            // on the xTR tab so the user sees the xTR status straight away.
            .onOpenURL { url in
                if url.scheme == "lispxtr" { router.selected = .xtr }
            }
            // The tabs are an opacity-toggled ZStack (all always in the hierarchy), so
            // PingView's onAppear/onDisappear never fire on a tab switch. Drive the ping's
            // tab-leave grace (keep pinging 10s so the map-cache/Logs counters can be
            // watched, then stop) off the actual tab selection instead.
            .onChange(of: router.selected) { old, new in
                if new == .ping { ping.cancelGrace() }
                else if old == .ping { ping.keepAliveBriefly(10) }
            }
        }
    }

    // The content column: the six tab views plus the version footer.
    private var contentStack: some View {
        VStack(spacing: 0) {
            tabs
            versionFooter
                // Duo: give the footer breathing room above so the version line looks
                // vertically centered in the strip below the content card.
                .padding(.top, Device.isDuo ? 18 : 2)
                .padding(.bottom, 34)
        }
    }

    // The version caption shown under the content. Shared by the Duo layout (in contentStack)
    // and the other-iPhone layout (above the bottom pill bar).
    private var versionFooter: some View {
        Text("LISP xTR app version \(Self.version)")
            .font(.caption2)
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity)
            // Form/List screens (Ping, LIG, xTR) bleed their grouped-gray
            // background into the bottom safe area; an opaque strip keeps the
            // version line on the same clean surface as Map-Cache and Logs.
            .background(Color(.systemBackground))
    }

    // The six tab views, kept alive in a ZStack (only the selected one visible) so tab
    // state survives switching — a custom bar is used instead of the system tab bar,
    // which caps at 5 items on iPhone and collapses the rest into a "More" tab. The bar
    // FLOATS on the right edge (an overlay, not a reserved column) so the content keeps
    // the full screen width — a reserved column made wide log/lig lines wrap/truncate —
    // and it stays visible in both portrait and landscape.
    private var tabs: some View {
        ZStack {
            MapCacheView().opacity(router.selected == .mapCache ? 1 : 0)
                .allowsHitTesting(router.selected == .mapCache)
            LogsView().opacity(router.selected == .logs ? 1 : 0)
                .allowsHitTesting(router.selected == .logs)
            PingView().opacity(router.selected == .ping ? 1 : 0)
                .allowsHitTesting(router.selected == .ping)
            LigView().opacity(router.selected == .lig ? 1 : 0)
                .allowsHitTesting(router.selected == .lig)
            LTRView().opacity(router.selected == .ltr ? 1 : 0)
                .allowsHitTesting(router.selected == .ltr)
            ConfigView().opacity(router.selected == .xtr ? 1 : 0)
                .allowsHitTesting(router.selected == .xtr)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onAppear {
            // Resume a persisted-enabled xTR on launch. Who runs it (app vs the
            // always-on extension) depends on the Overlay App VPN switch.
            XTRCoordinator.reconcile(engine: engine, config: config, tunnel: tunnel)
        }
    }

    // The tab pill: the six tabs as a COMPACT labeled white pill on the right edge, sized to
    // its contents (like the native Hosts/Share action pill) — small icons over small labels,
    // so the six stack into a short pill rather than a tall rail.
    private func verticalTabBar() -> some View {
        VStack(spacing: 16) {
            tabButton(.mapCache, "tablecells", "Map-Cache")
            tabButton(.logs, "doc.plaintext", "Logs")
            tabButton(.ping, "dot.radiowaves.left.and.right", "Ping")
            tabButton(.lig, "magnifyingglass", "LIG")
            tabButton(.ltr, "point.3.filled.connected.trianglepath.dotted", "LTR")
            tabButton(.xtr, "gearshape", "xTR")
        }
        .padding(.vertical, 10)
        .padding(.horizontal, 6)
        // Soft gray fill (a touch darker than the white content) so the pill reads as a
        // distinct control and the tab icons/labels stand out.
        .background(Color(.systemGray5), in: RoundedRectangle(cornerRadius: 22, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 22, style: .continuous)
            .stroke(Color(.separator).opacity(0.4), lineWidth: 0.5))
    }

    // HORIZONTAL variant of the tab pill — the six tabs laid out in a row. Used only on the Duo's
    // unfolded portrait, where there's no side lane and plenty of top whitespace: the pill rides
    // up level with the time/wifi.
    private func horizontalTabBar() -> some View {
        HStack(spacing: 18) {
            tabButton(.mapCache, "tablecells", "Map-Cache")
            tabButton(.logs, "doc.plaintext", "Logs")
            tabButton(.ping, "dot.radiowaves.left.and.right", "Ping")
            tabButton(.lig, "magnifyingglass", "LIG")
            tabButton(.ltr, "point.3.filled.connected.trianglepath.dotted", "LTR")
            tabButton(.xtr, "gearshape", "xTR")
        }
        .padding(.vertical, 8)
        .padding(.horizontal, 14)
        .background(Color(.systemGray5), in: RoundedRectangle(cornerRadius: 22, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 22, style: .continuous)
            .stroke(Color(.separator).opacity(0.4), lineWidth: 0.5))
    }

    // One tab button inside the pill: small icon over its name; selected tab is tinted green.
    private func tabButton(_ tab: AppTab, _ icon: String, _ label: String) -> some View {
        Button { router.selected = tab } label: {
            VStack(spacing: 1) {
                Image(systemName: icon).font(.system(size: 14))
                Text(label).font(.system(size: 8, weight: .semibold))
                    .lineLimit(1).minimumScaleFactor(0.6)
            }
            .frame(width: 40, height: 32)
            .foregroundStyle(router.selected == tab ? Color.lispGreen : Color.primary.opacity(0.85))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

extension View {
    // Width of the lane the floating Duo tab pill occupies: pill body (50pt frame + 6pt
    // horizontal padding each side = 62) + 6pt trailing gap + a little breathing room.
    static var duoPillLane: CGFloat { 74 }

    // On the Duo, reserve a trailing lane the width of the floating tab pill as a SAFE-AREA
    // inset on a List/Form/ScrollView, so its rows/controls clear the pill while the view's
    // own background still bleeds full-width to the screen's right edge. No-op on other devices.
    // Must be applied to the scrollable INSIDE each tab's NavigationStack (a NavigationStack
    // re-establishes its own safe area, so an inset applied above it never reaches the rows).
    @ViewBuilder func duoPillInset() -> some View {
        // No-op for now: the tab pill lives in the far-right status/toolbar LANE (below the
        // native action buttons), not over the content, so the content needs no extra inset —
        // the system safe area already keeps it clear of that lane.
        self
    }
}

struct StatusHeader: View {
    @EnvironmentObject var engine: LispEngine
    @EnvironmentObject var config: LispConfig
    @ObservedObject var netName = NetworkName.shared

    // "<addr> (en0 -> MyWiFi)" / "<addr> (pdp_ip0 -> Carrier)" — the network name
    // is appended when iOS lets us read it (Wi-Fi needs the wifi-info entitlement +
    // location permission; cellular carrier is usually unavailable on modern iOS).
    private func rlocLabel(_ rloc: DiscoveredRLOC) -> String {
        let iface = rloc.interfaceName
        var suffix = ""
        if iface == "en0", let s = netName.wifiSSID, !s.isEmpty {
            suffix = " \u{2192} \(s)"
        } else if iface.hasPrefix("pdp_ip"), let c = netName.cellularName, !c.isEmpty {
            suffix = " \u{2192} \(c)"
        }
        return "\(rloc.address.addressString) (\(iface)\(suffix))"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Circle()
                    .fill(engine.running ? Color.lispGreen : Color.gray)
                    .frame(width: 10, height: 10)
                Text(engine.running ? "LISP is active" : "LISP is inactive")
                    .font(.headline)
                // LISP uptime — since the Enable LISP toggle was last turned on.
                // Minute-granularity, ticks once a minute ("< 1m", "5m", "1h3m",
                // "1d3h").
                if engine.running, let s = engine.lispStart {
                    TimelineView(.periodic(from: .now, by: 60)) { ctx in
                        Text(formatUptimeMinutes(s, asOf: ctx.date))
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if engine.behindNAT {
                    Text("behind NAT")
                        .font(.caption.bold())
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(Color.orange.opacity(0.25))
                        .clipShape(Capsule())
                }
            }
            // LISP app uptime — since the app process launched. Only shown when
            // it differs from the LISP uptime (i.e. LISP was re-enabled after
            // launch); if LISP came up with the app the two are equal, so the
            // separate line would be redundant. Ticks once a minute.
            if engine.running, let s = engine.lispStart,
               s.timeIntervalSince(engine.appStart) >= 2 {
                TimelineView(.periodic(from: .now, by: 60)) { ctx in
                    (Text("LISP app uptime ").foregroundStyle(.secondary)
                     + Text(formatUptimeMinutes(engine.appStart, asOf: ctx.date)))
                        .font(.caption.monospaced())
                }
            }
            if engine.running {
                Group {
                    Text("Hostname ").foregroundStyle(.secondary) +
                    Text(engine.xtrName).foregroundStyle(Color.lispBlue).bold()
                    Text("EID ").foregroundStyle(.secondary) +
                    Text(config.eidString.isEmpty ? "unconfigured" : config.eidString)
                        .foregroundStyle(Color.lispGreen).bold()
                    // Keep "<addr> (iface → SSID)" on ONE line, shrinking the font if the
                    // network name makes it too long to fit.
                    (Text("RLOC ").foregroundStyle(.secondary) +
                     Text(engine.rloc.map { rlocLabel($0) } ?? "none")
                        .foregroundStyle(Color.lispRed))
                        .lineLimit(1)
                        .minimumScaleFactor(0.5)
                    if let t = engine.translatedRLOC {
                        // The RTR-reported translated DATA port (engine.advertisedPort)
                        // — the same value we put in @tp and the RTRs use to forward.
                        Text("translated RLOC:port ").foregroundStyle(.secondary) +
                        Text("\(t.addressString):\(String(engine.advertisedPort))")
                            .foregroundStyle(Color.lispRed)
                    }
                    // Multi-homing: the other interface(s)' RLOC + translated
                    // RLOC:port (each interface is registered as its own RLOC).
                    if config.multihomingEnabled {
                        ForEach(engine.mhInterfaces.filter {
                            $0.interfaceName != engine.rloc?.interfaceName
                        }, id: \.interfaceName) { iface in
                            (Text("RLOC ").foregroundStyle(.secondary) +
                             Text(rlocLabel(iface)).foregroundStyle(Color.lispRed))
                                .lineLimit(1)
                                .minimumScaleFactor(0.5)
                            if let tr = engine.ifaceTranslated[iface.interfaceName] {
                                Text("translated RLOC:port ").foregroundStyle(.secondary) +
                                Text("\(tr.rloc.addressString):\(String(tr.port))")
                                    .foregroundStyle(Color.lispRed)
                            }
                        }
                    }
                    Text("registers sent ").foregroundStyle(.secondary) +
                    Text(String(engine.registrationsSent)) +
                    Text(", groups joined ").foregroundStyle(.secondary) +
                    Text(String(config.joinedGroups.count))

                    // The LispTunnel extension is a separate process that iOS does NOT reload
                    // when the app is reinstalled — it keeps running the OLD binary until the
                    // VPN is toggled (or LISP is disabled/re-enabled). That made freshly-built
                    // fixes look like they "didn't work". Surface it instead of guessing.
                    if let ev = engine.engineVersion, ev != AppInfo.version {
                        (Text("⚠︎ xTR running ").foregroundStyle(Color.lispRed) +
                         Text(ev).foregroundStyle(Color.lispRed) +
                         Text(", app is ").foregroundStyle(.secondary) +
                         Text(AppInfo.version).foregroundStyle(.secondary) +
                         Text(" — toggle VPN to reload").foregroundStyle(Color.lispRed))
                    }
                }
                .font(.caption.monospaced())
            }
        }
        .padding(.vertical, 4)
    }
}

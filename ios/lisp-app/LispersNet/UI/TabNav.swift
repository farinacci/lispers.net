//
// TabNav.swift
//
// Tab navigation shared across the app. On the iPhone Duo (iPhone19,4) iOS renders
// a view's nav-bar toolbar items as a floating vertical glass pill on the right edge
// (under the status/location cluster). To get the tab buttons to live IN that pill —
// stacked with each tab's own action buttons (Share / Hostnames / Clear) — the tab
// buttons must be REAL nav-bar toolbar items, not a custom overlay. A custom overlay
// is a separate floating view and iOS will never merge it into the toolbar pill.
//
// So: on the Duo, every tab view adds `.tabNavToolbar(router)` which injects the six
// tab buttons as native `.topBarTrailing` toolbar items. Other iPhones keep the
// custom right-edge pill overlay (ContentView.verticalTabBar) and this is a no-op —
// the whole nav-bar-pill design is Duo-only, per Dino's request.
//

import SwiftUI

enum AppTab: Hashable { case mapCache, logs, ping, lig, ltr, xtr }

/// Shared tab selection. Owned by the app, read by ContentView (which view to show)
/// and written by the per-view nav-bar tab buttons on the Duo.
final class TabRouter: ObservableObject {
    @Published var selected: AppTab = .mapCache
}

enum Device {
    /// The hardware model identifier, e.g. "iPhone19,4" (the Duo) or "iPhone18,1".
    /// On the simulator uname() reports the host Mac, so read the real id from the env.
    static let modelIdentifier: String = {
        if let sim = ProcessInfo.processInfo.environment["SIMULATOR_MODEL_IDENTIFIER"] {
            return sim
        }
        var s = utsname()
        uname(&s)
        return withUnsafeBytes(of: &s.machine) { raw -> String in
            let ptr = raw.baseAddress!.assumingMemoryBound(to: CChar.self)
            return String(cString: ptr)
        }
    }()

    /// True only on the iPhone Duo. NB: iPhone19,2 is the 18 Pro, so match the full
    /// string, never the "iPhone19," prefix. In the simulator, DUO_LAYOUT=1 forces it
    /// on so the toolbar/tab-switch logic can be exercised (the sim won't render the
    /// floating pill, but the buttons appear in the top bar and switch tabs).
    static let isDuo: Bool = {
        #if targetEnvironment(simulator)
        if ProcessInfo.processInfo.environment["DUO_LAYOUT"] == "1" { return true }
        #endif
        return modelIdentifier == "iPhone19,4"
    }()
}

/// One tab button as a native nav-bar item: a small icon over a tiny name, kept compact so
/// all six fit the Duo nav bar without iOS overflowing one into a "…" menu. Selected = green.
private func tabNavButton(_ router: TabRouter, _ tab: AppTab, _ icon: String, _ label: String) -> some View {
    Button {
        router.selected = tab
    } label: {
        VStack(spacing: 1) {
            Image(systemName: icon).font(.system(size: 13))
            Text(label).font(.system(size: 8, weight: .semibold))
                .lineLimit(1).minimumScaleFactor(0.5)
        }
        .frame(width: 30)
    }
    .tint(router.selected == tab ? Color.lispGreen : nil)
}

extension View {
    /// No-op. The tabs are the VERTICAL labeled overlay pill (ContentView.verticalTabBar): native
    /// toolbar items can't be both labeled and vertical (iOS lays labeled items horizontally
    /// across the top, which is too crowded on the Duo), so the tab pill is a floating overlay
    /// column. Only the per-view ACTION buttons stay native. (Kept so every view compiles.)
    func tabNavToolbar(_ router: TabRouter) -> some View { self }
}

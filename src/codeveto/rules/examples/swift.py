"""Examples for the swift pack."""

from codeveto.rules.base import bad, good

_PLIST_HEAD = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
    '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
    '<plist version="1.0">\n'
    "<dict>\n"
    "\t<key>CFBundleIdentifier</key>\n"
    "\t<string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>\n"
)
_PLIST_TAIL = "</dict>\n</plist>\n"

EXAMPLES = {
    "swift/force-try": [
        bad(
            "Sources/Profile/ProfileStore.swift",
            "import Foundation\n"
            "\n"
            "struct ProfileStore {\n"
            "    let url: URL\n"
            "\n"
            "    func load() -> Profile {\n"
            "        let data = try! Data(contentsOf: url)  // expect\n"
            "        return try! JSONDecoder().decode(Profile.self, from: data)  // expect\n"
            "    }\n"
            "}\n",
            note="A missing or corrupt file crashes the app instead of showing an error.",
        ),
        bad(
            "App/Sync/SyncClient.swift",
            "func refresh() async -> [Item] {\n"
            "    try! await api.items()  // expect\n"
            "}\n",
            note="A network error becomes a crash.",
        ),
        good(
            "Sources/Profile/ProfileStore.swift",
            "import Foundation\n"
            "\n"
            "struct ProfileStore {\n"
            "    let url: URL\n"
            "\n"
            "    // Never use try! here: the file may be missing.\n"
            "    func load() throws -> Profile {\n"
            "        let data = try Data(contentsOf: url)\n"
            "        return try JSONDecoder().decode(Profile.self, from: data)\n"
            "    }\n"
            "\n"
            "    func cached() -> Profile? {\n"
            "        try? load()\n"
            "    }\n"
            "}\n",
            note="try and try? report or tolerate the failure; the comment only mentions try!.",
        ),
        good(
            "Tests/ProfileTests/ProfileStoreTests.swift",
            "import XCTest\n"
            "@testable import Profile\n"
            "\n"
            "final class ProfileStoreTests: XCTestCase {\n"
            "    func testLoad() {\n"
            "        let profile = try! ProfileStore(url: fixtureURL).load()\n"
            '        XCTAssertEqual(profile.name, "Ada")\n'
            "    }\n"
            "}\n",
            note="Test code is not reported.",
        ),
        good(
            "Sources/Log/Format.swift",
            'let banner = "use try! only for literals"\n'
            'let pattern = #"try!\\s+"#\n',
            note="Strings only mention try!.",
        ),
    ],
    "swift/ats-disabled": [
        bad(
            "App/Info.plist",
            _PLIST_HEAD + "\t<key>NSAppTransportSecurity</key>\n"
            "\t<dict>\n"
            "\t\t<key>NSAllowsArbitraryLoads</key>  <!-- expect -->\n"
            "\t\t<true/>\n"
            "\t</dict>\n" + _PLIST_TAIL,
            note="Every connection may use plain HTTP.",
        ),
        bad(
            "App/Info.plist",
            _PLIST_HEAD + "\t<key>NSAppTransportSecurity</key>\n"
            "\t<dict>\n"
            "\t\t<key>NSAllowsArbitraryLoads</key>\n"
            "\t\t<true/>  <!-- expect -->\n"
            "\t</dict>\n" + _PLIST_TAIL,
            old=_PLIST_HEAD + "\t<key>NSAppTransportSecurity</key>\n"
            "\t<dict>\n"
            "\t\t<key>NSAllowsArbitraryLoads</key>\n"
            "\t\t<false/>\n"
            "\t</dict>\n" + _PLIST_TAIL,
            note="Flipping the value from false to true is reported on the value line.",
        ),
        good(
            "App/Info.plist",
            _PLIST_HEAD + "\t<key>NSAppTransportSecurity</key>\n"
            "\t<dict>\n"
            "\t\t<key>NSAllowsLocalNetworking</key>\n"
            "\t\t<true/>\n"
            "\t\t<key>NSExceptionDomains</key>\n"
            "\t\t<dict>\n"
            "\t\t\t<key>legacy.example.com</key>\n"
            "\t\t\t<dict>\n"
            "\t\t\t\t<key>NSExceptionAllowsInsecureHTTPLoads</key>\n"
            "\t\t\t\t<true/>\n"
            "\t\t\t</dict>\n"
            "\t\t</dict>\n"
            "\t</dict>\n" + _PLIST_TAIL,
            note="Exceptions scoped to one host and to the local network.",
        ),
        good(
            "App/Info.plist",
            _PLIST_HEAD + "\t<!-- <key>NSAllowsArbitraryLoads</key><true/> -->\n"
            "\t<key>NSAppTransportSecurity</key>\n"
            "\t<dict>\n"
            "\t\t<key>NSAllowsArbitraryLoads</key>\n"
            "\t\t<false/>\n"
            "\t</dict>\n" + _PLIST_TAIL,
            note="Set to false, and a commented-out entry.",
        ),
        good(
            "Config/Settings.plist",
            _PLIST_HEAD + "\t<key>NSAllowsArbitraryLoads</key>\n\t<true/>\n" + _PLIST_TAIL,
            note="Only Info.plist configures App Transport Security.",
        ),
        bad(
            "MyApp/MyApp-Info.plist",
            _PLIST_HEAD + "\t<key>NSAppTransportSecurity</key>\n"
            "\t<dict>\n"
            "\t\t<key>NSAllowsArbitraryLoads</key>  <!-- expect -->\n"
            "\t\t<true/>\n"
            "\t</dict>\n" + _PLIST_TAIL,
            note="Older Xcode projects name the file <Target>-Info.plist.",
        ),
        good(
            "MyApp/MyApp-Info.plist",
            _PLIST_HEAD + "\t<key>NSAppTransportSecurity</key>\n"
            "\t<dict>\n"
            "\t\t<key>NSAllowsArbitraryLoads</key>\n"
            "\t\t<false/>\n"
            "\t</dict>\n" + _PLIST_TAIL,
            note="A <Target>-Info.plist that keeps App Transport Security on.",
        ),
    ],
}

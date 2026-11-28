import XCTest
@testable import Shop

final class ReceiptPrinterTests: XCTestCase {
    override func setUpWithError() throws {
        #if os(Windows)
        throw XCTSkip("The receipt printer driver only exists on Apple platforms")
        #endif
        try XCTSkipUnless(ProcessInfo.processInfo.environment["PRINTER"] != nil,
                          "set PRINTER to run the hardware tests")
    }

    func testPrintsTheTotal() throws {
        let printer = ReceiptPrinter(width: 32)
        let lines = printer.render(Receipt(total: 1234, currency: "EUR"))
        XCTAssertEqual(lines.last, "TOTAL            EUR 12.34")
    }

    func testWrapsLongItemNames() async throws {
        let printer = ReceiptPrinter(width: 16)
        let lines = printer.render(Receipt(items: ["A very long item name"]))
        XCTAssertEqual(lines.count, 2)
        await fulfillment(of: [printer.flushed], timeout: 2)
    }
}

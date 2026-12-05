import XCTest

final class BenchShowcaseUITests: XCTestCase {
    override func setUpWithError() throws {
        continueAfterFailure = false
    }

    func testLaunchesFormAndNavigatesToShaderTab() {
        let app = XCUIApplication()
        app.launch()

        XCTAssertTrue(app.staticTexts["form_heading"].waitForExistence(timeout: 5))
        let shaderTab = app.tabBars.buttons["Shader"]
        XCTAssertTrue(shaderTab.waitForExistence(timeout: 5))
        shaderTab.tap()
        XCTAssertTrue(app.staticTexts["shader_heading"].waitForExistence(timeout: 5))
    }
}

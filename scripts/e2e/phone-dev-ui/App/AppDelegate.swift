import UIKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        #if DEBUG
        if PhoneUIStateDriver.coldAttach {
            // No scene exists yet, so the overlay has to wait for one; nothing calls it again later.
            PhoneUIStateDriver.prepareBeforeAgentStart()
            let overlay = XCLoomDevEdgeHandleController.shared
            overlay.attachIfNeeded()
            NSLog(
                "[PhoneUIStateDriver] cold attach at launch: scenes=%d attached=%d waiting=%d",
                application.connectedScenes.count,
                overlay.overlayWindow == nil ? 0 : 1,
                overlay.isWaitingForScene ? 1 : 0
            )
        }
        #endif
        return true
    }

    func application(
        _ application: UIApplication,
        configurationForConnecting connectingSceneSession: UISceneSession,
        options: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let config = UISceneConfiguration(name: "Default", sessionRole: connectingSceneSession.role)
        config.delegateClass = SceneDelegate.self
        return config
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: windowScene)
        let checkout = CheckoutViewController()
        window.rootViewController = UINavigationController(rootViewController: checkout)
        window.makeKeyAndVisible()
        self.window = window
        #if DEBUG
        if !PhoneUIStateDriver.coldAttach {
            PhoneUIStateDriver.prepareBeforeAgentStart()
            XCLoomHotAgent.shared.start()
            PhoneUIStateDriver.drive(checkout: checkout)
        }
        #endif
    }
}

// Touch probe for `xcloom sim calibrate`.
//
// Every touch-down anywhere on the window updates one accessibility label to
// "n=<count> x=<x> y=<y>", where (x, y) is the touch location in window points (the
// interface's coordinate space, which is what the accessibility tree reports). The calibrator
// sends touches at known digitizer coordinates and reads this label back.

import UIKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(
        _ application: UIApplication,
        configurationForConnecting connectingSceneSession: UISceneSession,
        options: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let config = UISceneConfiguration(name: nil, sessionRole: connectingSceneSession.role)
        config.delegateClass = SceneDelegate.self
        return config
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(
        _ scene: UIScene,
        willConnectTo session: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: windowScene)
        window.rootViewController = ProbeViewController()
        window.makeKeyAndVisible()
        self.window = window
    }
}

final class ProbeViewController: UIViewController {
    private let label = UILabel()
    private var count = 0

    override var supportedInterfaceOrientations: UIInterfaceOrientationMask { .all }

    override func loadView() {
        view = ProbeView { [weak self] point in self?.record(point) }
        view.backgroundColor = .systemBackground
        label.accessibilityIdentifier = "touchprobe.last"
        label.text = "n=0"
        label.font = .monospacedSystemFont(ofSize: 17, weight: .regular)
        label.textAlignment = .center
        label.isUserInteractionEnabled = false
        label.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(label)
        NSLayoutConstraint.activate([
            label.centerXAnchor.constraint(equalTo: view.safeAreaLayoutGuide.centerXAnchor),
            label.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 8),
        ])
    }

    private func record(_ point: CGPoint) {
        count += 1
        label.text = String(format: "n=%d x=%.1f y=%.1f", count, point.x, point.y)
        label.accessibilityLabel = label.text
    }
}

final class ProbeView: UIView {
    private let onTouch: (CGPoint) -> Void

    init(onTouch: @escaping (CGPoint) -> Void) {
        self.onTouch = onTouch
        super.init(frame: .zero)
        isMultipleTouchEnabled = false
    }

    required init?(coder: NSCoder) { fatalError("not used") }

    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
        guard let touch = touches.first, let window else { return }
        onTouch(touch.location(in: window))
    }
}

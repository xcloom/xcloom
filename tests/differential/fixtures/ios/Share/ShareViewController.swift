import DiffKit
import UIKit

final class ShareViewController: UIViewController {
    override func viewDidLoad() {
        super.viewDidLoad()
        let label = UILabel()
        label.text = DiffKit.greeting(for: "share")
        view.addSubview(label)
    }
}

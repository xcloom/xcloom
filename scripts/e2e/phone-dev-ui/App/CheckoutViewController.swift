import UIKit

/// A small checkout screen that gives the overlay real content to sit on. `apply(branchId:)` draws
/// the look of the active branch.
final class CheckoutViewController: UIViewController {
    private let scroll = UIScrollView()
    private let stack = UIStackView()
    private let promo = UILabel()
    private let placeOrder = UIButton(configuration: .filled())

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "Checkout"
        navigationItem.largeTitleDisplayMode = .always
        navigationController?.navigationBar.prefersLargeTitles = true
        view.backgroundColor = .systemGroupedBackground

        scroll.translatesAutoresizingMaskIntoConstraints = false
        scroll.alwaysBounceVertical = true
        view.addSubview(scroll)
        stack.axis = .vertical
        stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false
        scroll.addSubview(stack)
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: view.topAnchor),
            scroll.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            scroll.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            stack.topAnchor.constraint(equalTo: scroll.contentLayoutGuide.topAnchor, constant: 8),
            stack.bottomAnchor.constraint(equalTo: scroll.contentLayoutGuide.bottomAnchor, constant: -24),
            stack.leadingAnchor.constraint(equalTo: view.layoutMarginsGuide.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: view.layoutMarginsGuide.trailingAnchor)
        ])

        promo.text = "Free delivery on orders over $40"
        promo.font = .preferredFont(forTextStyle: .subheadline)
        promo.adjustsFontForContentSizeCategory = true
        promo.textColor = .systemGreen
        promo.isHidden = true
        stack.addArrangedSubview(promo)

        let items: [(String, String, String)] = [
            ("cup.and.saucer.fill", "Oat Flat White", "$4.80"),
            ("birthday.cake.fill", "Almond Croissant", "$3.90"),
            ("leaf.fill", "Matcha Cookie", "$2.60")
        ]
        let card = makeCard()
        let rows = UIStackView()
        rows.axis = .vertical
        rows.spacing = 14
        for (symbol, name, price) in items {
            rows.addArrangedSubview(makeItemRow(symbol: symbol, name: name, price: price))
        }
        embed(rows, in: card)
        stack.addArrangedSubview(card)

        let totals = makeCard()
        let totalRows = UIStackView(arrangedSubviews: [
            makeTotalRow("Subtotal", "$11.30", emphasized: false),
            makeTotalRow("Delivery", "$2.00", emphasized: false),
            makeTotalRow("Total", "$13.30", emphasized: true)
        ])
        totalRows.axis = .vertical
        totalRows.spacing = 8
        embed(totalRows, in: totals)
        stack.addArrangedSubview(totals)
        stack.setCustomSpacing(20, after: totals)

        var config = placeOrder.configuration
        config?.title = "Place Order"
        config?.cornerStyle = .large
        config?.buttonSize = .large
        placeOrder.configuration = config
        // The same tag format `xcloom` stamps on SwiftUI bodies, pointing at this line.
        placeOrder.accessibilityIdentifier = "xcloom.src:\(#fileID):\(#line):PlaceOrderButton"
        // The tap count is exposed to the accessibility tree so a script can check that touches
        // outside the overlay handle still reach the app.
        placeOrder.accessibilityValue = "0 taps"
        placeOrder.addAction(UIAction { [weak self] _ in self?.countTap() }, for: .touchUpInside)
        stack.addArrangedSubview(placeOrder)
    }

    private var taps = 0

    private func countTap() {
        taps += 1
        placeOrder.accessibilityValue = "\(taps) taps"
    }

    /// The fixture's stand-in for branch code: the screen is drawn from the active branch id, so
    /// what the app shows always matches what the overlay reports as active.
    func apply(branchId: String) {
        promo.isHidden = branchId != "checkout-promo"
        var config = placeOrder.configuration
        if branchId == "checkout-pill" {
            config?.title = "Pay $13.30"
            config?.baseBackgroundColor = .systemIndigo
            config?.cornerStyle = .capsule
        } else {
            config?.title = "Place Order"
            config?.baseBackgroundColor = nil
            config?.cornerStyle = .large
        }
        placeOrder.configuration = config
        view.layoutIfNeeded()
    }

    private func makeCard() -> UIView {
        let card = UIView()
        card.backgroundColor = .secondarySystemGroupedBackground
        card.layer.cornerRadius = 16
        card.layer.cornerCurve = .continuous
        return card
    }

    private func embed(_ content: UIView, in card: UIView) {
        content.translatesAutoresizingMaskIntoConstraints = false
        card.addSubview(content)
        NSLayoutConstraint.activate([
            content.topAnchor.constraint(equalTo: card.topAnchor, constant: 16),
            content.bottomAnchor.constraint(equalTo: card.bottomAnchor, constant: -16),
            content.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 16),
            content.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -16)
        ])
    }

    private func makeItemRow(symbol: String, name: String, price: String) -> UIView {
        let icon = UIImageView(image: UIImage(systemName: symbol))
        icon.tintColor = .systemBrown
        icon.contentMode = .scaleAspectFit
        icon.widthAnchor.constraint(equalToConstant: 28).isActive = true
        let nameLabel = UILabel()
        nameLabel.text = name
        nameLabel.font = .preferredFont(forTextStyle: .body)
        nameLabel.adjustsFontForContentSizeCategory = true
        nameLabel.numberOfLines = 0
        let priceLabel = UILabel()
        priceLabel.text = price
        priceLabel.font = .preferredFont(forTextStyle: .body)
        priceLabel.adjustsFontForContentSizeCategory = true
        priceLabel.textColor = .secondaryLabel
        priceLabel.setContentHuggingPriority(.required, for: .horizontal)
        let row = UIStackView(arrangedSubviews: [icon, nameLabel, priceLabel])
        row.spacing = 12
        row.alignment = .center
        return row
    }

    private func makeTotalRow(_ title: String, _ value: String, emphasized: Bool) -> UIView {
        let left = UILabel()
        left.text = title
        left.font = .preferredFont(forTextStyle: emphasized ? .headline : .subheadline)
        left.adjustsFontForContentSizeCategory = true
        let right = UILabel()
        right.text = value
        right.font = .preferredFont(forTextStyle: emphasized ? .headline : .subheadline)
        right.adjustsFontForContentSizeCategory = true
        right.setContentHuggingPriority(.required, for: .horizontal)
        let row = UIStackView(arrangedSubviews: [left, right])
        row.spacing = 12
        return row
    }
}

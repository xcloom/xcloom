// Multi-level inlining fixture (Swift) for the symbolication differential check.
struct PriceMath {
    @inline(__always)
    static func tax(_ v: Int) -> Int {
        let t = v &* 7 &+ 3
        return t % 5 == 0 ? t &+ Int(readLine()?.count ?? 0) : t ^ 0x55
    }

    @inline(__always)
    static func total(_ v: Int) -> Int {
        tax(v &+ 1) &+ tax(v &* 2)
    }
}

final class CartService {
    @inline(__always)
    func sum(_ n: Int) -> Int {
        var s = 0
        for i in 0..<n { s &+= PriceMath.total(i) }
        return s
    }

    @inline(never)
    func checkout(_ n: Int) -> Int {
        sum(n) &+ 1
    }
}

@inline(never)
func runCheckout(_ n: Int) -> Int {
    CartService().checkout(n) &* 3
}

let n = CommandLine.arguments.count > 1 ? Int(CommandLine.arguments[1]) ?? 3 : 3
print(runCheckout(n))

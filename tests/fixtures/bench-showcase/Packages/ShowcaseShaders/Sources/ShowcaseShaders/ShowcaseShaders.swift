import Foundation
import SwiftUI

public struct RippleUniforms: Equatable, Sendable {
    public let time: Float
    public let amplitude: Float

    public init(time: Float, amplitude: Float) {
        self.time = max(0, time)
        self.amplitude = min(max(amplitude, 0), 1)
    }
}

public enum ShowcaseShaders {
    public static func makeUniforms(elapsedSeconds: Double, amplitude: Double) -> RippleUniforms {
        RippleUniforms(time: Float(elapsedSeconds), amplitude: Float(amplitude))
    }

    @available(iOS 17.0, *)
    public static func rippleTint(uniforms: RippleUniforms) -> Shader {
        ShaderLibrary.bundle(.module).rippleTint(
            .float(uniforms.time),
            .float(uniforms.amplitude)
        )
    }
}

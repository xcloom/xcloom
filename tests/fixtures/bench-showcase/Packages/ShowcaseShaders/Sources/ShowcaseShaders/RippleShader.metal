#include <metal_stdlib>
using namespace metal;

[[ stitchable ]] half4 rippleTint(
    float2 position,
    half4 currentColor,
    float time,
    float amplitude
) {
    float wave = sin(position.x * 0.04 + time * 3.0) * cos(position.y * 0.04 - time * 2.0);
    half shift = half(wave * amplitude * 0.15);
    return half4(
        clamp(currentColor.r + shift, half(0.0), half(1.0)),
        clamp(currentColor.g - shift * half(0.5), half(0.0), half(1.0)),
        clamp(currentColor.b + shift * half(0.75), half(0.0), half(1.0)),
        currentColor.a
    );
}

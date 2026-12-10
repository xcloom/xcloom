Pod::Spec.new do |s|
  s.name             = 'VendorPod'
  s.version          = '1.0.0'
  s.summary          = 'Vendored XCFramework pod fixture.'
  s.homepage         = 'https://example.invalid/VendorPod'
  s.license          = { :type => 'MIT' }
  s.author           = 'XCLoom Fixture'
  s.source           = { :path => '.' }
  s.ios.deployment_target = '17.0'
  s.vendored_frameworks = 'VendorSDK.xcframework'
end

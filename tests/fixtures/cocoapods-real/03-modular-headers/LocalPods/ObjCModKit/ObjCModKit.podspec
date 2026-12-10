Pod::Spec.new do |s|
  s.name             = 'ObjCModKit'
  s.version          = '1.0.0'
  s.summary          = 'Modular headers static ObjC pod fixture.'
  s.homepage         = 'https://example.invalid/ObjCModKit'
  s.license          = { :type => 'MIT' }
  s.author           = 'XCLoom Fixture'
  s.source           = { :path => '.' }
  s.ios.deployment_target = '17.0'
  s.source_files     = 'Classes/**/*.{h,m}'
  s.public_header_files = 'Classes/**/*.h'
end

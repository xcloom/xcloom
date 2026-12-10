Pod::Spec.new do |s|
  s.name             = 'DynKit'
  s.version          = '1.0.0'
  s.summary          = 'Dynamic framework pod fixture.'
  s.homepage         = 'https://example.invalid/DynKit'
  s.license          = { :type => 'MIT' }
  s.author           = 'XCLoom Fixture'
  s.source           = { :path => '.' }
  s.ios.deployment_target = '17.0'
  s.swift_version    = '5.0'
  s.source_files     = 'Sources/**/*.swift'
end

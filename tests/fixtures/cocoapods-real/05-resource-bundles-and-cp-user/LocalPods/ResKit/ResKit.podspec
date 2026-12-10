Pod::Spec.new do |s|
  s.name             = 'ResKit'
  s.version          = '1.0.0'
  s.summary          = 'Resource bundle + [CP-User] script pod fixture.'
  s.homepage         = 'https://example.invalid/ResKit'
  s.license          = { :type => 'MIT' }
  s.author           = 'XCLoom Fixture'
  s.source           = { :path => '.' }
  s.ios.deployment_target = '17.0'
  s.swift_version    = '5.0'
  s.source_files     = 'Sources/**/*.swift'
  s.resource_bundles = {
    'ResKitAssets' => ['Resources/*.txt']
  }
  s.script_phase = {
    :name => 'GenerateResStamp',
    :script => 'echo "cp-user-ran" > "${DERIVED_FILE_DIR}/cp_user_stamp.txt"',
    :execution_position => :before_compile
  }
end

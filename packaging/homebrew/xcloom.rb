# Homebrew formula template for XCLoom.
#
# When cutting a tagged release (vX.Y.Z), update `version` and replace the four
# `REPLACE_WITH_SHA256_*` placeholders with the matching entries from the release's
# `checksums.txt`, then publish to the Homebrew tap repository.

require "json"
require "open3"

class Xcloom < Formula
  desc "Build, preview, hot-reload, sign, verify, and ship Apple-platform apps"
  homepage "https://xcloom.dev"
  version "0.12.1"
  # Core local engine is FSL-1.1-ALv2 (converts to Apache-2.0 after two years);
  # skills/ is Apache-2.0. See docs/licensing.md.
  license :cannot_represent

  on_macos do
    on_arm do
      url "https://github.com/xcloom/xcloom/releases/download/v#{version}/xcloom-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_AARCH64_APPLE_DARWIN"
    end

    on_intel do
      url "https://github.com/xcloom/xcloom/releases/download/v#{version}/xcloom-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_X86_64_APPLE_DARWIN"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xcloom/xcloom/releases/download/v#{version}/xcloom-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_AARCH64_UNKNOWN_LINUX_GNU"
    end

    on_intel do
      url "https://github.com/xcloom/xcloom/releases/download/v#{version}/xcloom-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_X86_64_UNKNOWN_LINUX_GNU"
    end
  end

  def install
    bin.install "xcloom"
    pkgshare.install "runtime" if Dir.exist?("runtime/ios")
    doc.install "NOTICE" if File.exist?("NOTICE")
    prefix.install "LICENSE" if File.exist?("LICENSE")
    prefix.install "LICENSE-FSL-1.1-ALv2" if File.exist?("LICENSE-FSL-1.1-ALv2")
    prefix.install "LICENSE-APACHE" if File.exist?("LICENSE-APACHE")
    (prefix/"skills").install "skills/LICENSE-APACHE" if File.exist?("skills/LICENSE-APACHE")
    generate_completions_from_executable(bin/"xcloom", "completions")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/xcloom --version")
    doctor_json, status = Open3.capture2(bin/"xcloom", "doctor", "--json")
    assert_includes [0, 1], status.exitstatus
    parsed = JSON.parse(doctor_json)
    assert_kind_of Hash, parsed
    assert parsed.key?("ok") && parsed.key?("host_tools")
  end
end

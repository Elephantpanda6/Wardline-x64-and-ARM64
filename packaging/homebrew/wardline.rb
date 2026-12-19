class Wardline < Formula
  desc "Zero-secret capability broker, kernel sandbox (L0-L2), and audit runtime for AI agents"
  homepage "https://github.com/Elephantpanda6/Wardline-x64-and-ARM64"
  version "1.0.0"
  license any_of: ["MIT", "Apache-2.0"]

  # Update sha256 digests from the release SHA256SUMS asset when cutting a release tag.
  on_macos do
    on_arm do
      url "https://github.com/Elephantpanda6/Wardline-x64-and-ARM64/releases/download/v#{version}/wardline-macos-arm64.tar.gz"
      sha256 "REPLACE_WITH_SHA256_MACOS_ARM64"
    end
    on_intel do
      url "https://github.com/Elephantpanda6/Wardline-x64-and-ARM64/releases/download/v#{version}/wardline-macos-x64.tar.gz"
      sha256 "REPLACE_WITH_SHA256_MACOS_X64"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Elephantpanda6/Wardline-x64-and-ARM64/releases/download/v#{version}/wardline-linux-arm64.tar.gz"
      sha256 "REPLACE_WITH_SHA256_LINUX_ARM64"
    end
    on_intel do
      url "https://github.com/Elephantpanda6/Wardline-x64-and-ARM64/releases/download/v#{version}/wardline-linux-x64.tar.gz"
      sha256 "REPLACE_WITH_SHA256_LINUX_X64"
    end
  end

  def install
    bin.install "wardline"
    bin.install "wardline-guard"
    bin.install "wardline-mcp"
    bin.install "wardline-verify"
    bin.install "wardline-guest-agent"
  end

  test do
    output = shell_output("#{bin}/wardline doctor --json")
    assert_match "abi_version", output
  end
end

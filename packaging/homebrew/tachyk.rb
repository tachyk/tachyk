class Tachyk < Formula
  desc "RAM-first, Kubernetes-compatible container orchestrator"
  homepage "https://tachyk.dev"
  version "0.5.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/tachyk/tachyk/releases/download/v0.5.0/tachyk-v0.5.0-darwin-aarch64.tar.gz"
      sha256 "1603cd926790916074e634f5107a71fbaf302cc4b9390e244e2a93b33984c7dd"
    end
    on_intel do
      url "https://github.com/tachyk/tachyk/releases/download/v0.5.0/tachyk-v0.5.0-darwin-x86_64.tar.gz"
      sha256 "13e87b54ce1c374ff40022922d014a324ad0e6a348f245fda7d4a66bef4e9c7b"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/tachyk/tachyk/releases/download/v0.5.0/tachyk-v0.5.0-linux-aarch64.tar.gz"
      sha256 "e9645e11b2a086d778efbaa15d8d5eea8d941c31ba4aeca5e17f78196b6cc790"
    end
    on_intel do
      url "https://github.com/tachyk/tachyk/releases/download/v0.5.0/tachyk-v0.5.0-linux-x86_64.tar.gz"
      sha256 "98018f283910c8ecd2ffd31d658c31247a9c0451d59ef918b22b30006e2c461a"
    end
  end

  def install
    bin.install "tachyk"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/tachyk --version")
  end
end

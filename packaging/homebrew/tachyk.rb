class Tachyk < Formula
  desc "RAM-first, Kubernetes-compatible container orchestrator"
  homepage "https://tachyk.dev"
  version "0.3.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/tachyk/tachyk/releases/download/v0.3.0/tachyk-v0.3.0-darwin-aarch64.tar.gz"
      sha256 "bf04644ec4891b6401bbc5fe7eae382babd26a0d7e0791ec4e78a728355007ea"
    end
    on_intel do
      url "https://github.com/tachyk/tachyk/releases/download/v0.3.0/tachyk-v0.3.0-darwin-x86_64.tar.gz"
      sha256 "21bb131cfe23b50994988ec7c3e53651e42da9d2200566df0793a3d239ebb00e"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/tachyk/tachyk/releases/download/v0.3.0/tachyk-v0.3.0-linux-aarch64.tar.gz"
      sha256 "1aba9f0fa75c34bd0545640a8514b5000f4ccb571be733c25736a729cbcd8230"
    end
    on_intel do
      url "https://github.com/tachyk/tachyk/releases/download/v0.3.0/tachyk-v0.3.0-linux-x86_64.tar.gz"
      sha256 "072c76b6669dd05603f89fe700ee3d70016e83372abf14fcdffddf1930cc5035"
    end
  end

  def install
    bin.install "tachyk"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/tachyk --version")
  end
end

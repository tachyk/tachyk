class Tachyk < Formula
  desc "RAM-first, Kubernetes-compatible container orchestrator"
  homepage "https://tachyk.dev"
  version "0.5.1"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/tachyk/tachyk/releases/download/v0.5.1/tachyk-v0.5.1-darwin-aarch64.tar.gz"
      sha256 "345902a2a998c78296a859870090db56a07e9596b83ef6b8ecf5cad3ea4db8c4"
    end
    on_intel do
      url "https://github.com/tachyk/tachyk/releases/download/v0.5.1/tachyk-v0.5.1-darwin-x86_64.tar.gz"
      sha256 "d1e872a7d9da2b7836d5cd782eefebb4871e7e6447693bd0aabb9ac2eab9eca0"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/tachyk/tachyk/releases/download/v0.5.1/tachyk-v0.5.1-linux-aarch64.tar.gz"
      sha256 "75fbd9ac17409f97055d0119c5a7719cf20cac0a1e9bd81b32711572173903f8"
    end
    on_intel do
      url "https://github.com/tachyk/tachyk/releases/download/v0.5.1/tachyk-v0.5.1-linux-x86_64.tar.gz"
      sha256 "91fd7542f4ad2c93bfb6ff8482fd21436f6a8f7d6d0a4d44476372f9f9a4f142"
    end
  end

  def install
    bin.install "tachyk"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/tachyk --version")
  end
end

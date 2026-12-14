cask "codepulse" do
  arch arm: "arm64", intel: "x64"

  version "3.4.1"
  sha256 arm: :no_check,
         intel: :no_check

  url "https://github.com/codepulse-oss/CodePulse/releases/download/v#{version}/CodePulse-#{version}-#{arch}.dmg",
      verified: "github.com/codepulse-oss/CodePulse/"
  name "CodePulse"
  desc "Local-first AI Code Intelligence, AST Security, Reachability & Verification Cockpit"
  homepage "https://github.com/codepulse-oss/CodePulse"

  livecheck do
    url :url
    strategy :github_latest
  end

  app "CodePulse.app"

  zap trash: [
    "~/Library/Application Support/CodePulse",
    "~/Library/Preferences/dev.codepulse.desktop.plist",
    "~/.codepulse",
  ]
end

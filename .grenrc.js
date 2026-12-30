// The only fix in this release was merged from a private advisory, so it has no pull request.
const releasesWithoutPullRequests = {
  "v3.2.2": `
#### 🐛 Bug Fixes

- [**security**] Refuse a signature if the message has more than one root element (CVE-2022-39299) [GHSA-m974-647v-whv7](https://github.com/node-saml/passport-saml/security/advisories/GHSA-m974-647v-whv7)`,
};

module.exports = {
  dataSource: "prs",
  prefix: "",
  onlyMilestones: false,
  ignoreTagsWith: ["beta"],
  ignoreLabels: [
    "closed",
    "breaking-change",
    "enhancement",
    "deprecation",
    "dependencies",
    "bug",
    "documentation",
    "tests",
    "chore",
    "javascript",
    "github_actions",
  ],
  ignoreIssuesWith: ["duplicate"],
  tags: "all",
  groupBy: {
    "Major Changes": ["breaking-change"],
    "Minor Changes": ["enhancement"],
    Deprecations: ["deprecation"],
    Dependencies: ["dependencies"],
    "Bug Fixes": ["bug", "security"],
    Documentation: ["documentation"],
    Tests: ["tests"],
    "Technical Tasks": ["chore"],
    Other: ["..."],
  },
  changelogFilename: "CHANGELOG.md",
  username: "node-saml",
  repo: "passport-saml",
  template: {
    issue: function (placeholders) {
      const parts = [
        "-",
        placeholders.labels,
        placeholders.name,
        `[${placeholders.text}](${placeholders.url})`,
      ];
      return parts
        .filter((_) => _)
        .join(" ")
        .replace("  ", " ");
    },
    release: function (placeholders) {
      placeholders.body = placeholders.body.replace(
        "*No changelog for this release.*",
        releasesWithoutPullRequests[placeholders.release] ?? "\n_No changelog for this release._",
      );
      return `## ${placeholders.release} (${placeholders.date})\n${placeholders.body}`;
    },
    group: function (placeholders) {
      const iconMap = {
        Enhancements: "🚀",
        "Minor Changes": "🚀",
        Deprecations: "⚠️",
        "Bug Fixes": "🐛",
        Documentation: "📚",
        Tests: "🧪",
        "Technical Tasks": "⚙️",
        "Major Changes": "💣",
        Dependencies: "🔗",
      };
      const icon = iconMap[placeholders.heading] || "🙈";
      return "\n#### " + icon + " " + placeholders.heading + "\n";
    },
  },
};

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
  commitNotes: {
    // Merged from a private advisory, so it has no pull request.
    "8b7e3f5a91": {
      title:
        "Refuse the signature of a response that has more than one root element (CVE-2022-39299)",
      labels: ["bug", "security"],
      url: "https://github.com/node-saml/passport-saml/security/advisories/GHSA-m974-647v-whv7",
      text: "GHSA-m974-647v-whv7",
    },
    // Committed to `master` without a pull request.
    b696e5895b: {
      title: "Update xml-encryption because of a vulnerability in node-forge",
      labels: ["dependencies", "security"],
    },
    "21ff020e69": {
      title: "Do not delete the `name` option that the application passes",
      labels: ["bug"],
    },
    dd1699ac04: {
      title: "Drop support for Node 6",
      labels: ["breaking-change"],
    },
    "91bac34977": {
      title: "Check a Redirect signature on the original query string",
      labels: ["bug"],
    },
    "403a18998c": {
      title: "Require an exact match for the signature algorithm",
      labels: ["bug", "security"],
    },
    f6b1c885c0: {
      title: "Refuse an empty `cert`, which turned off the signature check",
      labels: ["bug", "security"],
    },
    "9ce59924ab": {
      title: "Refuse messages with a signature that does not cover what is used",
      labels: ["bug", "security"],
    },
  },
  tags: "all",
  groupBy: {
    "Major Changes": ["breaking-change"],
    "Minor Changes": ["enhancement"],
    Deprecations: ["deprecation"],
    Dependencies: ["dependencies"],
    "Bug Fixes": ["bug"],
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
        "\n_No changelog for this release._",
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

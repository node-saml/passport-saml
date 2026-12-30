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
      title: "Refuse a signature if the message has more than one root element (CVE-2022-39299)",
      labels: ["security"],
      url: "https://github.com/node-saml/passport-saml/security/advisories/GHSA-m974-647v-whv7",
      text: "GHSA-m974-647v-whv7",
    },
    // Committed to `master` without a pull request.
    b696e5895b: {
      title: "Update xml-encryption because of a vulnerability in node-forge",
      labels: ["dependencies", "security"],
      url: "https://github.com/node-saml/passport-saml/commit/b696e5895b8a7aa530280671d40ad487201a0564",
      text: "b696e58",
    },
    "21ff020e69": {
      title: "Do not delete the `name` option that the application passes",
      labels: ["bug"],
      url: "https://github.com/node-saml/passport-saml/commit/21ff020e694801a77d52cd53ad6077d59eb0792c",
      text: "21ff020",
    },
    dd1699ac04: {
      title: "Drop support for Node 6",
      labels: ["breaking-change"],
      url: "https://github.com/node-saml/passport-saml/commit/dd1699ac04ec3968f8a6c763138e6503e160eec4",
      text: "dd1699a",
    },
    "91bac34977": {
      title: "Check a Redirect signature on the original query string",
      labels: ["bug"],
      url: "https://github.com/node-saml/passport-saml/commit/91bac34977dec9a0ff3e9af3dda9dd2c8402b969",
      text: "91bac34",
    },
    "403a18998c": {
      title: "Require an exact match for the signature algorithm",
      labels: ["bug", "security"],
      url: "https://github.com/node-saml/passport-saml/commit/403a18998c573b545a3baac4cb37d4bd5bb41111",
      text: "403a189",
    },
    f6b1c885c0: {
      title: "Refuse an empty `cert`, which turned off the signature check",
      labels: ["bug", "security"],
      url: "https://github.com/node-saml/passport-saml/commit/f6b1c885c0717f1083c664345556b535f217c102",
      text: "f6b1c88",
    },
    "9ce59924ab": {
      title: "Refuse messages with a signature that does not cover what is used",
      labels: ["bug", "security"],
      url: "https://github.com/node-saml/passport-saml/commit/9ce59924ab849bb605ff7e406f1b5fcce09486bb",
      text: "9ce5992",
    },
  },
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

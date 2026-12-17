import { describe, expect, it } from "vitest";
import { parseInlineSpans, parseReleaseNotes } from "./releaseNotes";

describe("parseReleaseNotes", () => {
  it("keeps categorized changelog sections and strips Downloads, Quick Start, and SHA-256 tables", () => {
    const raw = [
      "### What's Changed",
      "",
      "#### Features",
      "- **ui**: unify `NodesView` speedtest into a split button (`8c31b7c`)",
      "- **routing**: add pointer drag reorder and live member delays (`a1b2c3d`)",
      "",
      "#### Fixes",
      "- **netstack**: relax Windows loopback RST poll cap (`4e5f6a7`)",
      "",
      "**Full Changelog**: https://github.com/Nexusyyan/bypax/compare/v0.3.10...v0.3.11",
      "",
      "### Downloads",
      "",
      "| Package | Platform | Description | SHA-256 |",
      "| --- | --- | --- | --- |",
      "| `bypax-v0.3.11-x86_64-windows-portable.zip` | Windows x64 | Portable | `21f173f050660cf` |",
      "",
      "### Quick Start",
      "",
      "- Extract and run `bypax.exe`.",
      "",
      "> Built transparently from source via GitHub Actions.",
    ].join("\n");

    const parsed = parseReleaseNotes(raw);
    expect(parsed.compareUrl).toBe("https://github.com/Nexusyyan/bypax/compare/v0.3.10...v0.3.11");
    expect(parsed.blocks).toHaveLength(4);
    expect(parsed.blocks[0]).toEqual({ kind: "heading", text: "Features" });
    expect(parsed.blocks[1].kind).toBe("list");
    if (parsed.blocks[1].kind === "list") {
      expect(parsed.blocks[1].items).toHaveLength(2);
      expect(parsed.blocks[1].items[0]).toContainEqual({ kind: "strong", text: "ui" });
      expect(parsed.blocks[1].items[0]).toContainEqual({ kind: "code", text: "NodesView" });
      expect(parsed.blocks[1].items[0]).toContainEqual({ kind: "code", text: "8c31b7c" });
    }
    expect(parsed.blocks[2]).toEqual({ kind: "heading", text: "Fixes" });
    expect(parsed.blocks[3].kind).toBe("list");
  });

  it("returns empty blocks for legacy Downloads-only releases instead of raw Markdown pipes", () => {
    const legacy = [
      "### Downloads",
      "",
      "| Package | Platform | Description | SHA-256 |",
      "| --- | --- | --- | --- |",
      "| `bypax-v0.3.11-x86_64-windows-portable.zip` | Windows x64 | Bundle | `deadbeef` |",
      "",
      "**Full Changelog**: https://github.com/Nexusyyan/bypax/compare/v0.3.10...v0.3.11",
    ].join("\n");

    const parsed = parseReleaseNotes(legacy);
    expect(parsed.blocks).toEqual([]);
    expect(parsed.compareUrl).toBe("https://github.com/Nexusyyan/bypax/compare/v0.3.10...v0.3.11");
  });

  it("parses plain bullet lists and inline links cleanly", () => {
    const plain = "- Multi-binary self-updater\n- See [docs](https://example.com/docs) for details";
    const parsed = parseReleaseNotes(plain);
    expect(parsed.blocks).toHaveLength(1);
    expect(parsed.blocks[0].kind).toBe("list");
    if (parsed.blocks[0].kind === "list") {
      expect(parsed.blocks[0].items).toHaveLength(2);
      expect(parsed.blocks[0].items[1]).toEqual([
        { kind: "text", text: "See docs for details" },
      ]);
    }
  });

  it("parses mixed bold and code inline spans safely", () => {
    expect(parseInlineSpans("**scope**: fix `utun` routing (`abc1234`)")).toEqual([
      { kind: "strong", text: "scope" },
      { kind: "text", text: ": fix " },
      { kind: "code", text: "utun" },
      { kind: "text", text: " routing (" },
      { kind: "code", text: "abc1234" },
      { kind: "text", text: ")" },
    ]);
  });
});

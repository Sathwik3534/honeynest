import { describe, expect, it } from "vitest";
import { displayUntrusted, formatCount } from "./format";

describe("formatCount", () => {
  it("abbreviates", () => {
    expect(formatCount(12)).toBe("12");
    expect(formatCount(1500)).toBe("1.5k");
    expect(formatCount(25_000)).toBe("25k");
    expect(formatCount(2_500_000)).toBe("2.5M");
  });
});

describe("displayUntrusted", () => {
  it("makes control and bidi characters visible", () => {
    expect(displayUntrusted("a\u001b[31mb")).toBe("a\\u001b[31mb");
    expect(displayUntrusted(`x${String.fromCharCode(0x202e)}y`)).toBe(
      "x" + String.fromCharCode(92) + "u202ey",
    );
    expect(displayUntrusted("l1\nl2")).toBe("l1⏎l2");
  });
  it("truncates", () => {
    expect(displayUntrusted("a".repeat(10), 4)).toBe("aaaa…");
  });
  it("leaves HTML as text (React escapes on render)", () => {
    expect(displayUntrusted("<script>alert(1)</script>")).toBe("<script>alert(1)</script>");
  });
});

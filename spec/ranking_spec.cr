require "./spec_helper"

describe KEV::Stats do
  it "matches a full ranking on both sides of the small-prefix cutoff" do
    today = Time.utc(2025, 1, 1)
    items = Array.new(211) do |i|
      key = (211 - i) % 95
      KEV::Vulnerability.new("CVE-2024-#{1000 + i}", "vendor#{key}", "app#{key}", "Issue", today, "d", "a", today, cwes: ["CWE-#{key + 1}"])
    end
    catalog = KEV::Catalog.new("v", today, items.size, items)
    full = catalog.stats(top: Int32::MAX, now: today)
    [0, 1, 5, 32, 33, 94, 95].each do |n|
      short = catalog.stats(top: n, now: today)
      short.top_vendors.should eq(full.top_vendors.first(n))
      short.top_products.should eq(full.top_products.first(n))
      short.top_cwes.should eq(full.top_cwes.first(n))
    end
  end

  it "keeps CWE number boundaries and flexible lookup forms" do
    KEV::Vulnerability.cwe_number("CWE-0002147483647").should eq(Int32::MAX)
    KEV::Vulnerability.cwe_number("CWE-2147483648").should be_nil
    KEV::Vulnerability.cwe_number("CWE-0000000000000000001 ").should eq(1)
    KEV::Vulnerability.cwe_number("CWE-20x").should be_nil
    KEV::Vulnerability.cwe_number(" cwe-020 ").should eq(20)
  end
end

require "./spec_helper"

describe KEV::Catalog do
  it "matches lowercase substring semantics in every field and preserves feed order" do
    now = Time.utc(2025, 1, 1)
    rows = ["Aaba", "ÉLÉMENT", "Vendor"].map_with_index do |name, i|
      KEV::Vulnerability.new("CVE-2025-#{1000 + i}", name, "Application", "Issue", now, "Description " * 8, "Action", now)
    end
    catalog = KEV::Catalog.new("v", now, rows.size, rows)
    ["", "Aa", "aba", "éLÉ", "tion", "ISSUE", "CVE-2025-10", "description " * 4, "missing"].each do |q|
      expected = rows.select do |v|
        {v.cve_id, v.vendor_project, v.vulnerability_name, v.short_description, v.product}.any?(&.downcase.includes?(q.downcase))
      end
      catalog.search(q).should eq(expected)
    end
  end
end

require "./spec_helper"

describe KEV::Vulnerability do
  it "compares UTC calendar days across offsets and the epoch" do
    now = Time.utc(1970, 1, 1)
    due = Time.parse_rfc3339("1970-01-01T00:59:59+01:00")
    entry = KEV::Vulnerability.new("CVE-0001-1234", "v", "p", "n", now, "d", "a", due, cwes: ["CWE-000", "cwe-0079 "])
    entry.overdue?(now).should be_true
    entry.days_until_due(now).should eq(-1)
    entry.days_until_due(now - 12.hours).should eq(0)
    entry.cve_year.should eq(1)
    entry.has_cwe?("0").should be_true
    entry.has_cwe?("79").should be_true
    entry.has_cwe?("9").should be_false
  end
end

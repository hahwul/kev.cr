require "../src/kev"
require "digest/crc32"

# Measure the operation only. Keep the result live and verify it outside the loop.
private def measure(&)
  # A fixed amount of work lets external tools compare CPU time and peak RSS.
  if ARGV.includes?("--fixed")
    before = GC.stats.total_bytes
    start = Time.instant
    value = yield
    99.times { value = yield }
    elapsed = (Time.instant - start).total_nanoseconds
    allocated = GC.stats.total_bytes - before
    return {Digest::CRC32.checksum(value.to_s), elapsed / 100, allocated / 100}
  end

  value = yield
  count = 1
  loop do
    start = Time.instant
    count.times { value = yield }
    break if Time.instant - start >= 1.millisecond || count >= 65536
    count *= 2
  end

  times = [] of Float64
  allocations = [] of Float64
  5.times do
    before = GC.stats.total_bytes
    start = Time.instant
    count.times { value = yield }
    times << (Time.instant - start).total_nanoseconds / count
    allocations << (GC.stats.total_bytes - before) / count
  end
  {Digest::CRC32.checksum(value.to_s), times.sort![2], allocations.sort![2]}
end

private def run_case(op, fixture, size)
  if op.in?({"vendor-text", "product-text", "title-text", "detail-text", "all-text"})
    return run_batch_case(op, fixture, size)
  end

  if op.in?({"top1", "top3", "top5", "top10", "top25"})
    return run_extended_case(op, fixture, size)
  end

  now = Time.utc(2026, 1, 5, 13)
  period = case fixture
           when "all"       then 1
           when "alternate" then 2
           when "weekly"    then 7
           when "sparse"    then 31
           when "none"      then 0
           else                  raise "Unknown fixture"
           end
  items = Array.new(size) do |i|
    hit = period > 0 && (i + 1) % period == 0
    date = now + (hit ? -1 : 2).days
    KEV::Vulnerability.new("CVE-#{hit ? 2024 : 2025}-#{1000 + i}", "Acme", "App", "Issue", now - 30.days, "Details", "Update", date, cwes: ["CWE-20", hit ? "CWE-079" : "CWE-22"])
  end
  query = KEV::Query.new(items)
  case op
  when "year"    then measure { query.year(2024).size }
  when "cwe"     then measure { query.cwe("79").size }
  when "overdue" then measure { query.overdue(now).size }
  when "due"     then measure { query.due_within(7.days, now).size }
  when "days"    then measure { items.sum { |v| v.days_until_due(now) } }
  else                raise "Unknown operation"
  end
end

private def run_extended_case(op, fixture, size)
  today = Time.utc(2026, 1, 1)
  items = Array.new(size) do |i|
    bucket = case fixture
             when "distinct"   then i
             when "pairs"      then i // 2
             when "skewed"     then i % 3 == 0 ? 0 : i
             when "bounded"    then i % 12
             when "descending" then size - i
             else                   raise "Unknown distribution"
             end
    KEV::Vulnerability.new("CVE-2025-#{1000 + i}", "vendor#{bucket}", "app#{bucket}", "Issue", today, "d", "a", today, cwes: ["CWE-#{bucket + 1}", "CWE-20"])
  end
  catalog = KEV::Catalog.new("v", today, size, items)
  top = op.lchop("top").to_i
  measure do
    stats = catalog.stats(top: top, now: today)
    {stats.top_vendors, stats.top_products, stats.top_cwes}
  end
end

private def run_batch_case(op, fixture, size)
  today = Time.utc(2025, 1, 1)
  entries = Array.new(size) do |i|
    text = case fixture
           when "leading"  then "Module #{i}"
           when "trailing" then "Project #{i} - MODULE"
           when "absent"   then "Unrelated record #{i}"
           when "sparse"   then i % 10 == 0 ? "a MoDule" : "Other #{i}"
           when "unicode"  then "모듈 Module #{i}"
           else                 raise "Unknown match"
           end
    KEV::Vulnerability.new("CVE-2025-#{1000 + i}", op.in?({"vendor-text", "all-text"}) ? text : "Vendor", op.in?({"product-text", "all-text"}) ? text : "App", op.in?({"title-text", "all-text"}) ? text : "Title", today, op.in?({"detail-text", "all-text"}) ? text : "Description", "Action", today)
  end
  catalog = KEV::Catalog.new("v", today, size, entries)
  query = "module"
  measure { catalog.search(query).map(&.cve_id) }
end

# Read a subset or the entire case file on standard input.
STDIN.each_line do |line|
  next if line.empty? || line.starts_with?('#')
  fields = line.split('\t')
  crc, elapsed, allocated = run_case(fields[0], fields[1], fields[2].to_i)
  if expected = fields[3]?
    raise "Result changed for #{line} (got #{crc})" unless expected.to_u32 == crc
  end
  puts "#{fields[0]}\t#{fields[1]}\t#{fields[2]}\t#{crc}\t#{elapsed.round(2)}\t#{allocated.round(2)}"
  STDOUT.flush
end

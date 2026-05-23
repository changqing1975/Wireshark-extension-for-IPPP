--wireshark功能扩展程序，使wireshark能够解析IP++数据包
--作者:常青
--Email:cq@ippp.xyz

local ippp_proto = Proto("IPPP", "IP++ protocol", "IP++ protocol")

-- local ippp_ver         = ProtoField.uint8("ippp.version",       "Version",                   base.DEC)
local ippp_ihl         = ProtoField.uint8("ippp.header_length", "Header Length",             base.DEC)
local ippp_tos         = ProtoField.uint8("ippp.tos",           "TOS",                       base.HEX)
local ippp_totlen      = ProtoField.uint16("ippp.total_length", "Total Length",              base.DEC)
local ippp_ttl         = ProtoField.uint8("ippp.ttl",           "TTL",                       base.DEC)
local ippp_protocol    = ProtoField.uint8("ippp.protocol",      "Protocol",                  base.DEC)
local ippp_exthdrnum   = ProtoField.uint8("ippp.exthdrnum",     "Extension Header Number",   base.DEC)
-- local ippp_dst_type    = ProtoField.uint8("ippp.dst_type",      "Destination Address Type",  base.DEC)
-- local ippp_dst_base    = ProtoField.uint8("ippp.dst_base",      "Destination Address Base",  base.DEC)
-- local ippp_dst_len     = ProtoField.uint8("ippp.dst_len",       "Destination Address Length",base.DEC)
local ippp_dst_addr    = ProtoField.string("ippp.dst_addr",     "Destination Address")
-- local ippp_src_type    = ProtoField.uint8("ippp.source_type",   "Source Address Type",       base.DEC)
-- local ippp_src_base    = ProtoField.uint8("ippp.source_base",   "Source Address Base",       base.DEC)
-- local ippp_src_len     = ProtoField.uint8("ippp.source_len",    "Source Address Length",     base.DEC)
local ippp_src_addr    = ProtoField.string("ippp.source_addr",  "Source Address")

ippp_proto.fields = {
	ippp_ihl,           --头长度
	ippp_tos,           --服务质量
	ippp_totlen,        --总长度
	ippp_ttl,           --存活时间（跳数限制）
	ippp_protocol,      --传输层协议
	ippp_exthdrnum,     --扩展头数
    -- ippp_dst_type,      --目的地址类型
    -- ippp_dst_base,      --目的地址起始级数
    -- ippp_dst_len,       --目的地址级数长度
    ippp_dst_addr,      --目的地址
    -- ippp_src_type,      --源地址类型
    -- ippp_src_base,      --源地址起始级数
    -- ippp_src_len,       --源地址级数长度
    ippp_src_addr,      --源地址
}

local protos = {
    [1]  = Dissector.get("icmp"),
    [6]  = Dissector.get("tcp"),
    [17] = Dissector.get("udp"),
}

local function addr_str(type, base_len, tvb)
    local addr
    if type == 0 then
        addr="/"
        if base_len:bitfield(0,4)~=0 then
            addr=addr..tostring(base_len:bitfield(0,4))
        end
    else
        addr="."
        if base_len:bitfield(0,4)~=0 then
            addr=addr..tostring(-base_len:bitfield(0,4))
        end
    end
    addr=addr.."#"
    for i=0,base_len:bitfield(4,4) do
        addr=addr..tostring(tvb(i*4, 1):uint()).."."..tostring(tvb(1+i*4, 1):uint()).."."..tostring(tvb(2+i*4, 1):uint()).."."..tostring(tvb(3+i*4, 1):uint())
        if i~=base_len:bitfield(4,4) then
            addr=addr.."-"
        end
    end
    return addr
end

function ippp_proto.dissector (tvb, pinfo, treeitem)
    local tvb_len = tvb:len()
 	local ippp_tree = treeitem:add(ippp_proto, tvb:range(tvb_len))
	-- ippp_tree:add(ippp_ver,       tvb(0, 1):bitfield(0,4))
	ippp_tree:add(ippp_ihl,       tvb(0, 1):bitfield(0,4))
	ippp_tree:add(ippp_exthdrnum, tvb(0, 1):bitfield(4,2))
	ippp_tree:add(ippp_tos,       tvb(1, 1))
	ippp_tree:add(ippp_totlen,    tvb(2, 2))
	ippp_tree:add(ippp_ttl,       tvb(4, 1))
	ippp_tree:add(ippp_protocol,  tvb(5, 1))
    ippp_tree:add(ippp_dst_addr,  addr_str(tvb(0, 1):bitfield(6,1), tvb(6, 1), tvb(8):tvb()))
    ippp_tree:add(ippp_src_addr,  addr_str(tvb(0, 1):bitfield(7,1), tvb(7, 1), tvb(8+(tvb(6, 1):bitfield(4,4)+1)*4):tvb()))
    local dissector = protos[tvb(5,1):uint()]
    if dissector ~= nil then
        dissector:call(tvb(8 + bit32.lshift(8, tvb(0, 1):bitfield(0,4))):tvb(), pinfo, treeitem)
    else
        Dissector.get("data"):call(tvb(8 + bit32.lshift(8, tvb(0, 1):bitfield(0,4))):tvb(), pinfo, treeitem)
    end
	-- pinfo.cols.src = "s"
	-- pinfo.cols.dst:set("d")
	-- pinfo.cols.protocol:set("IP++")
    pinfo.cols.protocol:append("-IP++")
	pinfo.cols.info:set("IP++ Protocol")
end

DissectorTable.get("ethertype"):add(0x0810, ippp_proto)
DissectorTable.get("ip.proto"):add(192, ippp_proto)         --ip++inipv4封装

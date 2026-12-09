#include "message_parsers.hpp"

#include "main.hpp"
#include "sessions_manager.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <vector>

#include <gtest/gtest.h>

// message_parsers.cpp references the io context and the session manager from
// the IPMI2.0 parser, even on the paths exercised here. Provide minimal
// definitions so this test does not need the daemon's session and D-Bus
// setup; neither function is reached by the tested parsers.
std::shared_ptr<boost::asio::io_context> getIoContext()
{
    return nullptr;
}

namespace session
{

std::shared_ptr<Session> Manager::getSession(SessionID /* sessionID */,
                                             RetrieveOption /* option */)
{
    return nullptr;
}

} // namespace session

namespace
{

// Complete ASF Ping message: RMCP header, IANA 4542, message type Ping,
// message tag, reserved byte and data length.
const std::vector<uint8_t> asfPingPacket = {
    0x06, 0x00, 0xff, 0x06, // RMCP header
    0xbe, 0x11, 0x00, 0x00, // ASF IANA
    0x80,                   // Message Type: Ping
    0x5a,                   // Message Tag
    0x00,                   // Reserved
    0x00,                   // Data Length
};

TEST(RmcpUnflatten, RejectsPacketShorterThanRmcpHeader)
{
    std::vector<uint8_t> packet(asfPingPacket.begin(),
                                asfPingPacket.begin() + 3);
    EXPECT_THROW(message::parser::unflatten(packet), std::runtime_error);
}

TEST(RmcpUnflatten, RejectsPacketShorterThanBasicHeader)
{
    // A 4-byte packet with a non-ASF message class passes the RMCP header
    // check but is too short to contain the session header format byte that
    // follows it. This path is independent of RMCP Ping support.
    std::vector<uint8_t> packet = {0x06, 0x00, 0xff, 0x07};
    EXPECT_THROW(message::parser::unflatten(packet), std::runtime_error);
}

#ifdef RMCP_PING

TEST(AsfUnflatten, AcceptsCompletePingHeader)
{
    auto packet = asfPingPacket;
    auto [msg, sessionHeader] = message::parser::unflatten(packet);

    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(msg->rmcpMsgClass, message::ClassOfMsg::ASF);
    EXPECT_EQ(msg->payloadType, message::PayloadType::IPMI);
    EXPECT_EQ(msg->asfMsgTag, 0x5a);
    EXPECT_EQ(sessionHeader, message::parser::SessionHeader::IPMI15);
}

TEST(AsfUnflatten, RejectsIncompletePingHeader)
{
    // The bare RMCP header and a packet one byte short of the complete ASF
    // Ping header must both be rejected before the message tag is read.
    // Build them with the range constructor so the buffer is exactly as long
    // as the packet, as it is for a received datagram; shrinking a larger
    // vector would keep its capacity and hide the out-of-bounds read.
    for (const auto size : {sizeof(message::parser::RmcpHeader_t),
                            sizeof(message::asfparser::AsfMessagePing_t) - 1})
    {
        std::vector<uint8_t> packet(asfPingPacket.begin(),
                                    asfPingPacket.begin() + size);
        EXPECT_THROW(message::parser::unflatten(packet), std::runtime_error);
    }
}

#else

TEST(AsfUnflatten, RejectsPingWhenDisabled)
{
    auto packet = asfPingPacket;
    EXPECT_THROW(message::parser::unflatten(packet), std::runtime_error);
}

#endif // RMCP_PING

} // namespace

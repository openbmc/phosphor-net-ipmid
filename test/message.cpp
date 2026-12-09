#include "message.hpp"

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

#include <gtest/gtest.h>

using message::Message;
using message::PayloadType;

namespace LAN = message::LAN;

// Regression test for the unchecked LAN request header read in
// Message::getCommand().
//
// An RMCP+ packet can carry an IPMI payload of any length. Before the fix,
// getCommand() reinterpreted a short payload as a LAN message request header
// and read the network function (offset 1) and command (offset 5) bytes
// without checking the payload size, so a payload shorter than the header
// caused an out-of-bounds read. The check must stay scoped to IPMI payloads:
// SOL and session-setup payloads carry no LAN header and may be shorter.

TEST(MessageGetCommand, RejectsShortIpmiPayload)
{
    Message message;
    message.payloadType = PayloadType::IPMI;

    // Short non-empty payloads come first: on the unfixed header the reads
    // at offsets 1 and 5 land just past a one-byte heap buffer and ASan
    // reports them as out-of-bounds reads. An empty payload has no heap
    // buffer at all, so it is checked last.
    const size_t shortSizes[] = {1, sizeof(LAN::header::Request) - 1, 0};
    for (const auto size : shortSizes)
    {
        message.payload.assign(size, 0);

        // A rejected payload must not produce a command. Keeping the value
        // observable also keeps the header read in the binary, so the
        // out-of-bounds read shows up under a sanitizer.
        uint32_t command = 0xFFFFFFFFU;
        EXPECT_THROW(command = message.getCommand(), std::runtime_error);
        EXPECT_EQ(command, 0xFFFFFFFFU);
    }
}

TEST(MessageGetCommand, ParsesIpmiLanRequestHeader)
{
    Message message;
    message.payloadType = PayloadType::IPMI;

    // A whole IPMI LAN message: request header, command, and trailer.
    // netfn 0x18 is NetFn App (0x06) shifted into the LAN header layout
    // with LUN 0, and cmd 0x01 is Get Device ID.
    message.payload = {
        LAN::requesterBMCAddress, // rsaddr
        0x18,                     // netfn
        0x00,                     // header checksum (not checked here)
        LAN::responderBMCAddress, // rqaddr
        0x00,                     // rqseq
        0x01,                     // cmd
        0x00,                     // trailer checksum (not checked here)
    };

    EXPECT_EQ(message.getCommand(), 0x00001801U);
}

TEST(MessageGetCommand, KeepsShortNonIpmiPayload)
{
    Message message;
    message.payloadType = PayloadType::SOL;
    message.payload = {0xAA};

    // Non-IPMI payloads have no LAN header to read. A one-byte SOL payload
    // must still report its payload type as the command identifier.
    EXPECT_EQ(message.getCommand(),
              static_cast<uint32_t>(PayloadType::SOL) << 16);
}

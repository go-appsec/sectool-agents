// Package box owns the seclab substrate: golden image bake, QEMU box
// lifecycle, the SSH control channel, and the in-guest nftables network
// policy.
//
// Nothing outside this package constructs QEMU arguments or nftables
// rules. The package imports nothing from bring-up or role packages.
// External code drives it through Manager, Box, and the BoxAPI seam
// implemented by boxtest.FakeBox in tests.
package box

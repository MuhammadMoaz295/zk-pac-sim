pragma circom 2.1.0;

include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/poseidon.circom";

template PolicyCheck() 
{
    // Private inputs (stay secret on the client)
    signal input balance;
    signal input amount;
    signal input interest_fee;
    signal input blinding_factor;

    // Public input (links this proof to the encrypted audit envelope)
    signal input audit_tag;

    // Public output (binding Poseidon commitment checked on-chain)
    signal output commitment;

    // 1. Range-check balance and amount to 64 bits (stops field wrap-around)
    component bal_bits = Num2Bits(64);
    bal_bits.in <== balance;

    component amt_bits = Num2Bits(64);
    amt_bits.in <== amount;

    // 2. Enforce balance >= amount
    component sufficient = GreaterEqThan(64);
    sufficient.in[0] <== balance;
    sufficient.in[1] <== amount;
    sufficient.out === 1;

    // 3. Enforce positive transfer (amount >= 1) and zero interest fee
    component positive = GreaterEqThan(64);
    positive.in[0] <== amount;
    positive.in[1] <== 1;
    positive.out === 1;

    interest_fee === 0;

    // 4. Bind private values + public audit_tag into Poseidon commitment
    component hasher = Poseidon(4);
    hasher.inputs[0] <== balance;
    hasher.inputs[1] <== amount;
    hasher.inputs[2] <== audit_tag;
    hasher.inputs[3] <== blinding_factor;

    commitment <== hasher.out;
}

component main {public [audit_tag]} = PolicyCheck();
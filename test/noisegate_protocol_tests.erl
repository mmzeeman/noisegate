-module(noisegate_protocol_tests).

-include_lib("eunit/include/eunit.hrl").

suite_mapping_test_() ->
    [?_assertEqual(8, length(noisegate_protocol:known_suites())),
     ?_assertEqual([1, 2, 3, 4, 11, 12, 13, 14],
                   [noisegate_protocol:suite_id(Suite)
                    || Suite <- noisegate_protocol:known_suites()]),
     ?_assertEqual([aesgcm_sha512_448, chachapoly_blake2b_448,
                    aesgcm_sha512_p384, chachapoly_blake2b_p384,
                    aesgcm_sha512_448_mlkem1024, chachapoly_blake2b_448_mlkem1024,
                    aesgcm_sha512_p384_mlkem1024, chachapoly_blake2b_p384_mlkem1024],
                   noisegate_protocol:known_suites())]
        ++ [?_assertEqual(Suite, noisegate_protocol:suite_atom(Id))
            || {Id, Suite} <- [{1, aesgcm_sha512_448},
                               {2, chachapoly_blake2b_448},
                               {3, aesgcm_sha512_p384},
                               {4, chachapoly_blake2b_p384},
                               {11, aesgcm_sha512_448_mlkem1024},
                               {12, chachapoly_blake2b_448_mlkem1024},
                               {13, aesgcm_sha512_p384_mlkem1024},
                               {14, chachapoly_blake2b_p384_mlkem1024}]].

suite_curves_test_() ->
    [{atom_to_list(Suite), ?_assertEqual(Curve, noisegate_protocol:suite_curve(Suite))}
     || {Suite, Curve} <- [{aesgcm_sha512_448, dh448},
                           {chachapoly_blake2b_448, dh448},
                           {aesgcm_sha512_p384, dhp384},
                           {chachapoly_blake2b_p384, dhp384},
                           {aesgcm_sha512_448_mlkem1024, {hybrid, dh448, mlkem1024}},
                           {chachapoly_blake2b_448_mlkem1024, {hybrid, dh448, mlkem1024}},
                           {aesgcm_sha512_p384_mlkem1024, {hybrid, dhp384, mlkem1024}},
                           {chachapoly_blake2b_p384_mlkem1024, {hybrid, dhp384, mlkem1024}}]].

noise_names_test_() ->
    [{atom_to_list(Suite), ?_assertEqual(Name, noisegate_protocol:noise_name(Suite))}
     || {Suite, Name} <- [
                          {aesgcm_sha512_448,                <<"Noise_IK_448_AESGCM_SHA512">>},
                          {chachapoly_blake2b_448,           <<"Noise_IK_448_ChaChaPoly_BLAKE2b">>},
                          {aesgcm_sha512_p384,               <<"Noise_IK_P384_AESGCM_SHA512">>},
                          {chachapoly_blake2b_p384,          <<"Noise_IK_P384_ChaChaPoly_BLAKE2b">>},
                          {aesgcm_sha512_448_mlkem1024,      <<"Noise_hybridIK_448+MLKEM1024_AESGCM_SHA512">>},
                          {chachapoly_blake2b_448_mlkem1024, <<"Noise_hybridIK_448+MLKEM1024_ChaChaPoly_BLAKE2b">>},
                          {aesgcm_sha512_p384_mlkem1024,     <<"Noise_hybridIK_P384+MLKEM1024_AESGCM_SHA512">>},
                          {chachapoly_blake2b_p384_mlkem1024,<<"Noise_hybridIK_P384+MLKEM1024_ChaChaPoly_BLAKE2b">>}
                         ]].

hello_header_roundtrip_test_() ->
    [?_test(begin
                Id = noisegate_protocol:suite_id(Suite),
                {Msg1Len, Msg2Len} = noisegate_protocol:msg1_length_range(Suite),

                Header1 = noisegate_protocol:hello_header(Id, Msg1Len),
                ?assertEqual({ok, Suite, Msg1Len}, noisegate_protocol:parse_hello_header(Header1)),

                Header2 = noisegate_protocol:hello_header(Id, Msg2Len),
                ?assertEqual({ok, Suite, Msg2Len}, noisegate_protocol:parse_hello_header(Header2))
            end) || Suite <- noisegate_protocol:known_suites()].

hello_accepts_longer_msg1_test() ->
    SuiteId = noisegate_protocol:suite_id(aesgcm_sha512_448),
    {Min, Max} = noisegate_protocol:msg1_length_range(aesgcm_sha512_448),
    Msg1Len = Min + 1,
    ?assert(Msg1Len =< Max),
    Msg1 = binary:copy(<<0>>, Msg1Len),
    Hello = noisegate_protocol:hello(SuiteId, Msg1),
    ?assertEqual({ok, aesgcm_sha512_448, Msg1Len},
                 noisegate_protocol:parse_hello_header(binary:part(Hello, 0, 8))),
    ?assertEqual(Msg1, binary:part(Hello, 8, Msg1Len)).

unknown_suite_test_() ->
    [?_assertEqual({reject, 2},
                   noisegate_protocol:parse_hello_header(
                     <<"NSGT", 2, Id, 32:16>>))
     || Id <- [0, 5, 6, 7, 8, 9, 10, 15, 255]].

parse_header_test() ->
    %% version
    ?assertEqual({reject, 1}, noisegate_protocol:parse_hello_header(<<"NSGT", 0, 5, 32:16>>)),
    ?assertEqual({reject, 1}, noisegate_protocol:parse_hello_header(<<"NSGT", 1, 5, 32:16>>)),
    ?assertEqual({reject, 1}, noisegate_protocol:parse_hello_header(<<"NSGT", 255, 9, 0:16>>)),
    %% suite
    ?assertEqual({reject, 2}, noisegate_protocol:parse_hello_header(<<"NSGT", 2, 0, 32:16>>)),
    ?assertEqual({reject, 2}, noisegate_protocol:parse_hello_header(<<"NSGT", 2, 25, 32:16>>)),
    %% framing
    ?assertEqual({error, bad_hello_header}, noisegate_protocol:parse_hello_header(<<"XNCR", 2, 5, 32:16>>)),
    ?assertEqual({error, bad_hello_header}, noisegate_protocol:parse_hello_header(<<"NSGT", 2, 5, 32>>)),
    ?assertEqual({error, bad_hello_header}, noisegate_protocol:parse_hello_header(<<>>)).

combo_test() ->
    ?assertEqual(2, length(noisegate_protocol:known_combos())),
    [begin
         Combo = noisegate_protocol:suite_combo(Suite),
         ?assert(lists:member(Combo, noisegate_protocol:known_combos())),
         ?assertEqual(Suite, noisegate_protocol:combo_suite(Combo,
                                                            noisegate_protocol:suite_curve(Suite)))
     end || Suite <- noisegate_protocol:known_suites()],
    ?assertEqual(aesgcm_sha512_p384,
                 noisegate_protocol:combo_suite(aesgcm_sha512, dhp384)),
    ?assertEqual(aesgcm_sha512_448_mlkem1024,
                 noisegate_protocol:combo_suite(aesgcm_sha512, {hybrid, dh448, mlkem1024})).

prologue_vector_test() ->
    Header = <<16#42, 16#4e, 16#43, 16#52, 2, 5, 0, 100>>,
    Nonce = <<1:128>>,
    EncTs = <<2:64>>,
    Expected = <<"noisegate/2", 0, Header/binary, Nonce/binary, EncTs/binary,
                 0, 8, "bob@host", 1:8>>,
    ?assertEqual(Expected,
                 noisegate_protocol:prologue(Header, Nonce, EncTs, <<"bob@host">>, 1)).

prologue_binds_header_and_target_test() ->
    Header = noisegate_protocol:hello_header(1, 100),
    Nonce = <<1:128>>,
    EncTs = <<2:64>>,
    Target = <<"bob@host">>,
    Prologue = noisegate_protocol:prologue(Header, Nonce, EncTs, Target, 1),
    [?assertNotEqual(Prologue,
                     noisegate_protocol:prologue(flip_byte(Header, Index), Nonce, EncTs, Target, 1))
     || Index <- lists:seq(0, 7)],
    [?assertNotEqual(Prologue,
                     noisegate_protocol:prologue(Header, Nonce, EncTs, flip_byte(Target, Index), 1))
     || Index <- lists:seq(0, byte_size(Target) - 1)].

wire_frames_test() ->
    Msg2 = <<1, 2, 3>>,
    ?assertEqual(<<"NSGT", 2, 0, 0, 3, Msg2/binary>>, noisegate_protocol:reply_ok(Msg2)),
    ?assertEqual(<<"NSGT", 2, 1, 0, 0>>, noisegate_protocol:reply_reject(1)),
    ?assertEqual(<<"NSGT", 2, 2, 0, 0>>, noisegate_protocol:reply_reject(2)),
    Tag = <<4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19>>,
    ?assertEqual(<<0, 16, Tag/binary>>, noisegate_protocol:confirm_frame(Tag)),
    ?assertEqual(<<0, 8, "bob@host">>, noisegate_protocol:encode_name(<<"bob@host">>)).

reply_header_test_() ->
    [?_test(begin
                Expected = noisegate_protocol:msg2_length(Suite),
                ?assertEqual({ok, Expected},
                             noisegate_protocol:parse_reply_header(<<"NSGT", 2, 0, Expected:16>>, Suite)),
                ?assertEqual({error, bad_reply_header},
                             noisegate_protocol:parse_reply_header(<<"NSGT", 2, 0, (Expected + 1):16>>, Suite)),
                ?assertEqual({error, bad_reply_header},
                             noisegate_protocol:parse_reply_header(<<"NSGT", 2, 0, (Expected - 1):16>>, Suite)),
                ?assertEqual({error, unsupported_version},
                             noisegate_protocol:parse_reply_header(<<"NSGT", 2, 1, 0:16>>, Suite)),
                ?assertEqual({error, unsupported_suite},
                             noisegate_protocol:parse_reply_header(<<"NSGT", 2, 2, 0:16>>, Suite)),
                [?assertEqual({error, bad_reply_header},
                              noisegate_protocol:parse_reply_header(Header, Suite))
                 || Header <- [<<"NSGT", 2, 1, 1:16>>, <<"NSGT", 2, 2, 1:16>>,
                               <<"NSGT", 2, 3, 0:16>>, <<"XNCR", 2, 0, Expected:16>>,
                               <<"NSGT", 1, 0, Expected:16>>, <<>>]]
            end) || Suite <- noisegate_protocol:known_suites()].

encode_name_test() ->
    Name = <<"node@host">>,
    Payload = noisegate_protocol:encode_name(Name),
    ?assertEqual(Payload, noisegate_protocol:encode_name(Name)),
    ?assertEqual({ok, Name}, noisegate_protocol:decode_name(Payload)),
    ?assertEqual({error, bad_payload},
                 noisegate_protocol:decode_name(<<3:16, "node@host">>)),
    ?assertEqual({error, bad_payload},
                 noisegate_protocol:decode_name(<<8:16, "node@host">>)),
    ?assertEqual({error, bad_name},
                 noisegate_protocol:decode_name(<<3:16, "bad">>)).

timestamp_test() ->
    SuiteId = 1,
    PubKey = crypto:strong_rand_bytes(57),
    Nonce = crypto:strong_rand_bytes(16),
    Timestamp = erlang:system_time(millisecond),
    EncTs = noisegate_protocol:encrypt_timestamp(SuiteId, PubKey, Nonce, Timestamp),
    ?assertEqual(8, byte_size(EncTs)),
    ?assertEqual(Timestamp,
                 noisegate_protocol:decrypt_timestamp(SuiteId, PubKey, Nonce, EncTs)).

mac1_test() ->
    SuiteId = 1,
    PubKey = crypto:strong_rand_bytes(57),
    Header = <<"NSGT", 2, 1, 0, 100>>,
    Nonce = crypto:strong_rand_bytes(16),
    EncTs = crypto:strong_rand_bytes(8),
    Msg1 = <<(crypto:strong_rand_bytes(99))/binary, 16#ff>>,
    Mac1 = noisegate_protocol:mac1(SuiteId, PubKey, Header, Nonce, EncTs, Msg1),
    ?assertEqual(16, byte_size(Mac1)),
    ?assert(noisegate_protocol:verify_mac1(SuiteId, PubKey, Header, Nonce, EncTs, Msg1, Mac1)),
    ?assertNot(noisegate_protocol:verify_mac1(SuiteId, PubKey, Header, Nonce, EncTs,
                                              <<(binary:part(Msg1, 0, 99))/binary, 0>>, Mac1)).

limits_test_() ->
    [?_test(begin
                Limits = noisegate_protocol:limits(Suite),
                {Min, Max} = maps:get(msg1_length, Limits),
                ?assert(Min =< Max),
                {Msg2Min, Msg2Max} = maps:get(msg2_length, Limits),
                ?assertEqual(Msg2Min, Msg2Max),
                ?assertEqual(18, maps:get(confirm_length, Limits))
            end) || Suite <- noisegate_protocol:known_suites()].

wire_message_lengths_test_() ->
    [?_test(begin
                {Min, Max} = noisegate_protocol:msg1_length_range(Suite),
                Msg2Len = noisegate_protocol:msg2_length(Suite),
                ?assertEqual({Min, Msg2Len},
                             actual_flight_lengths(Suite, 3)),
                ?assertEqual({Max, Msg2Len},
                             actual_flight_lengths(Suite, 255))
            end) || Suite <- wire_length_suites()].

wire_length_suites() ->
    case mlkem_supported() of
        true ->
            noisegate_protocol:known_suites();
        false ->
            [Suite || Suite <- noisegate_protocol:known_suites(),
                      noisegate_protocol:suite_pattern(Suite) =:= ik]
    end.

actual_flight_lengths(Suite, NameLen) ->
    NoiseName = noisegate_protocol:noise_name(Suite),
    Curve = noisegate_protocol:suite_curve(Suite),
    InitiatorKeys = herrie_keypair:new(Curve),
    ResponderKeys = herrie_keypair:new(Curve),
    Prologue = <<>>,
    {ok, Initiator0} =
        herrie:handshake([{noise, NoiseName}, {prologue, Prologue},
                          {s, InitiatorKeys},
                          {rs, herrie_keypair:pubkey(ResponderKeys)}],
                         initiator),
    {ok, Responder0} =
        herrie:handshake([{noise, NoiseName}, {prologue, Prologue},
                          {s, ResponderKeys}],
                         responder),
    Name = binary:copy(<<"a">>, NameLen),
    {ok, send, Msg1, Initiator1} =
        herrie:step_handshake(Initiator0,
                              {send, noisegate_protocol:encode_name(Name)}),
    {ok, rcvd, _, Responder1} =
        herrie:step_handshake(Responder0, {rcvd, Msg1}),
    {ok, send, Msg2, _Responder2} =
        herrie:step_handshake(Responder1, {send, <<>>}),
    _ = Initiator1,
    {byte_size(Msg1), byte_size(Msg2)}.

mlkem_supported() ->
    try crypto:supports(kems) of
        Kems -> lists:member(mlkem1024, Kems)
    catch
        error:function_clause -> false
    end.

flip_byte(Binary, Index) ->
    <<Prefix:Index/binary, Byte, Suffix/binary>> = Binary,
    <<Prefix/binary, (Byte bxor 1), Suffix/binary>>.

-module(noisegate_settings_tests).

-include_lib("eunit/include/eunit.hrl").

defaults_test() ->
    without_env("NOISEGATE_OPTFILE", fun() ->
        {ok, Settings} = noisegate_settings:parse(),
        ?assertEqual(aesgcm_sha256_25519_mlkem768, maps:get(suite, Settings)),
        ?assertEqual([aesgcm_sha256], maps:get(accept_suites, Settings)),
        ?assertEqual(5000, maps:get(handshake_timeout_ms,
                                    maps:get(hs_opts, Settings))),
        ?assertEqual(30000, maps:get(send_timeout_ms, Settings)),
        ?assertEqual(64, maps:get(max_pending, Settings)),
        ?assertEqual(120000, maps:get(clock_skew_ms, Settings)),
        ?assertEqual(10000, maps:get(replay_cache_max, Settings)),
        ?assertEqual(#{}, maps:get(key_options, Settings)),
        ?assertEqual(65518,
                     maps:get(chunk_size, maps:get(sender_policy, Settings))),
        ?assertEqual(67108864,
                     maps:get(max_packet, maps:get(receiver_policy, Settings)))
    end).

invalid_suite_names_allowed_values_test() ->
    Allowed = lists:flatten(lists:join(" | ",
                            [atom_to_list(S) || S <- noisegate_protocol:known_suites()])),
    with_file("{suite, foo}.\n", fun(Path) ->
        ?assertMatch({error, {invalid_setting, suite, foo, Allowed}},
                     noisegate_settings:parse(#{optfile => Path}))
    end).

invalid_positive_setting_names_allowed_values_test() ->
    with_file("{max_pending, zero}.\n", fun(Path) ->
        ?assertEqual({error, {invalid_setting, max_pending, zero,
                              "a positive integer"}},
                     noisegate_settings:parse(#{optfile => Path}))
    end).

accept_suites_forms_test() ->
    Both = [aesgcm_sha256, chachapoly_blake2s],
    Forms = ["[aesgcm_sha256, chachapoly_blake2s]",
             "[\"aesgcm_sha256\", \"chachapoly_blake2s\"]",
             "[<<\"aesgcm_sha256\">>, chachapoly_blake2s]",
             "[\"aesgcm_sha256, chachapoly_blake2s\"]",
             "\"aesgcm_sha256, chachapoly_blake2s\"",
             "<<\"aesgcm_sha256,chachapoly_blake2s\">>"],
    [with_file("{accept_suites, " ++ Form ++ "}.\n", fun(Path) ->
         {ok, Settings} = noisegate_settings:parse(#{optfile => Path}),
         ?assertEqual({Form, Both}, {Form, maps:get(accept_suites, Settings)})
     end) || Form <- Forms].

invalid_accept_suites_test() ->
    Allowed = "comma-separated cipher/hash combinations: aesgcm_sha256, "
              "chachapoly_blake2s, aesgcm_sha512, chachapoly_blake2b",
    Forms = ["[]", "\"\"", "[foo]", "[\"aesgcm_sha256\", \"foo\"]",
             "[aesgcm_sha256, 1.5]", "[[]]", "42"],
    [with_file("{accept_suites, " ++ Form ++ "}.\n", fun(Path) ->
         ?assertMatch({error, {invalid_setting, accept_suites, _, Allowed}},
                      noisegate_settings:parse(#{optfile => Path}))
     end) || Form <- Forms].

unknown_key_fails_test() ->
    without_env("NOISEGATE_TEST_UNSET", fun() ->
        Cases = [{"{accept_suite, chachapoly_blake2s}.", accept_suite},
                 {"{\"max_pendng\", 10}.", "max_pendng"},
                 {"{chunk_sise, {env, \"NOISEGATE_TEST_UNSET\"}}.", chunk_sise}],
        [with_file(Content ++ "\n", fun(Path) ->
             ?assertEqual({error, {bad_optfile, Path, {unknown_key, Key}}},
                          noisegate_settings:parse(#{optfile => Path}))
         end) || {Content, Key} <- Cases]
    end).

optfile_selection_test_() ->
    [{"parse(#{optfile => Path}) reads the file",
      fun() ->
          with_file("{suite, aesgcm_sha256_25519_mlkem768}.\n", fun(Path) ->
              {ok, Settings} = noisegate_settings:parse(#{optfile => Path}),
              ?assertEqual(aesgcm_sha256_25519_mlkem768, maps:get(suite, Settings))
          end)
      end},
     {"NOISEGATE_OPTFILE selects the file",
      fun() ->
          with_file("{suite, aesgcm_sha256_25519_mlkem768}.\n", fun(Path) ->
              with_env("NOISEGATE_OPTFILE", Path, fun() ->
                  {ok, Settings} = noisegate_settings:parse(),
                  ?assertEqual(aesgcm_sha256_25519_mlkem768, maps:get(suite, Settings))
              end)
          end)
      end},
     {"an explicit optfile option wins over NOISEGATE_OPTFILE",
      fun() ->
          with_file("{suite, aesgcm_sha256_25519_mlkem768}.\n", fun(Path) ->
              with_file("{suite, chachapoly_blake2b_448_mlkem1024}.\n", fun(EnvPath) ->
                  with_env("NOISEGATE_OPTFILE", EnvPath, fun() ->
                      {ok, Settings} = noisegate_settings:parse(#{optfile => Path}),
                      ?assertEqual(aesgcm_sha256_25519_mlkem768, maps:get(suite, Settings))
                  end)
              end)
          end)
      end},
     {"a missing optfile fails distribution startup",
      fun() ->
          without_env("NOISEGATE_OPTFILE", fun() ->
              ?assertMatch({error, {bad_optfile, "/noisegate/no/such/file.cfg", not_found}},
                           noisegate_settings:parse(#{optfile => "/noisegate/no/such/file.cfg"}))
          end)
      end},
     {"an empty NOISEGATE_OPTFILE is ignored and defaults apply",
      fun() ->
          with_env("NOISEGATE_OPTFILE", "", fun() ->
              {ok, Settings} = noisegate_settings:parse(),
              ?assertEqual(aesgcm_sha256_25519_mlkem768, maps:get(suite, Settings))
          end)
      end}].

key_options_test_() ->
    [{"key options come from the optfile and defaults are omitted",
      fun() ->
          with_file("{dir, \"/keys\"}.\n"
                    "{key_file, \"custom_key\"}.\n"
                    "{generate, false}.\n"
                    "{authorized_dirs, [\"/a\", \"/b\"]}.\n"
                    "{authorized_keys, [{\"25519+MLKEM768\", \"QUJD\", \"a@h\"}]}.\n",
                    fun(Path) ->
              {ok, Settings} = noisegate_settings:parse(#{optfile => Path}),
              ?assertEqual(#{dir => "/keys",
                             key_file => "custom_key",
                             generate => false,
                             authorized_dirs => ["/a", "/b"],
                             authorized_keys => [{"25519+MLKEM768", "QUJD", "a@h"}]},
                           maps:get(key_options, Settings))
          end)
      end},
     {"string key names and values are accepted",
      fun() ->
          with_file("{\"dir\", <<\"/keys\">>}.\n", fun(Path) ->
              {ok, Settings} = noisegate_settings:parse(#{optfile => Path}),
              ?assertEqual(#{dir => <<"/keys">>}, maps:get(key_options, Settings))
          end)
      end},
     {"an invalid key name is rejected",
      fun() ->
          with_file("{suite, aesgcm_sha256_25519_mlkem768}.\n{123, x}.\n", fun(Path) ->
              ?assertMatch({error, {bad_optfile, _, {invalid_key, 123}}},
                           noisegate_settings:parse(#{optfile => Path}))
          end)
      end}].

read_optfile_test_() ->
    [{"reads {Key, Value} tuples, atom or string keys, native or string values",
      fun() -> with_file(cfg(), fun(Path) ->
          {ok, Settings} = noisegate_settings:read_optfile(Path),
          ?assertEqual(aesgcm_sha256_25519_mlkem768, maps:get("suite", Settings)),
          ?assertEqual(16384, maps:get("chunk_size", Settings)),
          ?assertEqual("/var/lib/noisegate", maps:get("dir", Settings)),
          ?assertEqual(none, maps:get("compression", Settings)),
          ?assertEqual([{"a@host", "QUJD"}, {"b@host", "REVG"}],
                       maps:get("authorized_keys", Settings)),
          ?assertEqual({fixed, 4096}, maps:get("padding", Settings))
      end) end},
     {"% comments are ignored",
      fun() -> with_file("%% noisegate config\n{suite, aesgcm_sha256_25519_mlkem768}. % trailing\n", fun(Path) ->
          ?assertEqual({ok, #{"suite" => aesgcm_sha256_25519_mlkem768}},
                       noisegate_settings:read_optfile(Path))
      end) end},
     {"missing file",
      fun() ->
          ?assertMatch({error, {bad_optfile, _, _}},
                       noisegate_settings:read_optfile("/noisegate/no/such/file.cfg"))
      end},
     {"expressions are never evaluated",
      fun() -> with_file("begin os:cmd(\"touch /tmp/noisegate_pwned\"), {suite, aesgcm_sha256_25519_mlkem768} end.\n",
                         fun(Path) ->
          ?assertMatch({error, {bad_optfile, _, {1, erl_parse, "bad term"}}},
                       noisegate_settings:read_optfile(Path)),
          ?assertNot(filelib:is_file("/tmp/noisegate_pwned"))
      end) end},
     {"%% coding: utf-8 comment selects the encoding",
      fun() -> with_file(<<"%% coding: utf-8\n{dir, \"héllo\"}.\n"/utf8>>, fun(Path) ->
          {ok, Settings} = noisegate_settings:read_optfile(Path),
          ?assertEqual("héllo", maps:get("dir", Settings))
      end) end},
     {"non-tuple terms are rejected",
      fun() -> with_file("{suite, aesgcm_sha256_25519_mlkem768}.\n[1, 2].\n", fun(Path) ->
          ?assertMatch({error, {bad_optfile, _, {invalid_term, [1, 2]}}},
                       noisegate_settings:read_optfile(Path))
      end) end},
     {"invalid keys are rejected",
      fun() -> with_file("{suite, aesgcm_sha256_25519_mlkem768}.\n{123, x}.\n", fun(Path) ->
          ?assertMatch({error, {bad_optfile, _, {invalid_key, 123}}},
                       noisegate_settings:read_optfile(Path))
      end) end}].

parse_with_optfile_option_test() ->
    {ok, Settings} = parse_with_file(cfg(), fun(Path) ->
        noisegate_settings:parse(#{optfile => Path})
    end),
    ?assertEqual(aesgcm_sha256_25519_mlkem768, maps:get(suite, Settings)),
    ?assertEqual([{"a@host", "QUJD"}, {"b@host", "REVG"}],
                 maps:get(authorized_keys, maps:get(key_options, Settings))).

bad_optfile_fails_parse_test() ->
    ?assertMatch({error, {bad_optfile, _, _}},
                 noisegate_settings:parse(#{optfile => "/noisegate/no/such/file.cfg"})).

cfg() ->
    "% Noisegate distribution settings\n"
    "{dir, \"/var/lib/noisegate\"}.\n"
    "{suite, aesgcm_sha256_25519_mlkem768}.\n"
    "{chunk_size, 16384}.\n"
    "{compression, none}.\n"
    "{padding, {fixed, 4096}}.\n"
    "{authorized_keys, [{\"a@host\", \"QUJD\"},\n"
    "                    {\"b@host\", \"REVG\"}]}.\n".

with_file(Content, Fun) ->
    Path = "/tmp/noisegate_cfg_test_"
        ++ integer_to_list(erlang:unique_integer([positive])) ++ ".cfg",
    ok = file:write_file(Path, Content),
    try
        Fun(Path)
    after
        file:delete(Path)
    end.

with_env(Var, Value, Fun) ->
    Previous = os:getenv(Var),
    true = os:putenv(Var, Value),
    try Fun()
    after case Previous of
              false -> os:unsetenv(Var);
              OldValue -> os:putenv(Var, OldValue)
          end
    end.

without_env(Var, Fun) ->
    Previous = os:getenv(Var),
    os:unsetenv(Var),
    try Fun()
    after case Previous of
              false -> ok;
              OldValue -> os:putenv(Var, OldValue)
          end
    end.

parse_with_file(Content, Fun) ->
    with_file(Content, Fun).

optfile_env_test_() ->
    [{"a {env, Var} value is read from the OS environment",
      fun() ->
          with_env("NOISEGATE_TEST_SUITE", "aesgcm_sha256_25519_mlkem768", fun() ->
              with_file("{suite, {env, \"NOISEGATE_TEST_SUITE\"}}.\n", fun(Path) ->
                  {ok, Settings} = noisegate_settings:read_optfile(Path),
                  ?assertEqual("aesgcm_sha256_25519_mlkem768", maps:get("suite", Settings)),
                  {ok, Parsed} = noisegate_settings:parse(#{optfile => Path}),
                  ?assertEqual(aesgcm_sha256_25519_mlkem768, maps:get(suite, Parsed))
              end)
          end)
      end},
     {"an unset or empty variable removes the setting",
      fun() ->
          without_env("NOISEGATE_TEST_CHUNK_SIZE", fun() ->
              with_file("{chunk_size, {env, \"NOISEGATE_TEST_CHUNK_SIZE\"}}.\n", fun(Path) ->
                  ?assertEqual({ok, #{}}, noisegate_settings:read_optfile(Path)),
                  {ok, Settings} = noisegate_settings:parse(#{optfile => Path}),
                  ?assertEqual(65518,
                               maps:get(chunk_size, maps:get(sender_policy, Settings)))
              end)
          end)
      end},
     {"{env, Var} items expand inside lists and missing ones are dropped",
      fun() ->
          without_env("NOISEGATE_TEST_MISSING", fun() ->
              with_env("NOISEGATE_TEST_KEYS", "c@host R1VG\n", fun() ->
                  with_file("{authorized_keys, [{\"a@host\", \"QUJD\"},\n"
                             "                   {env, \"NOISEGATE_TEST_KEYS\"},\n"
                             "                   {env, \"NOISEGATE_TEST_MISSING\"}]}.\n", fun(Path) ->
                      {ok, Settings} = noisegate_settings:read_optfile(Path),
                      ?assertEqual([{"a@host", "QUJD"}, "c@host R1VG\n"],
                                   maps:get("authorized_keys", Settings))
                  end)
              end)
          end)
      end},
     {"a non-string variable name is rejected",
      fun() -> with_file("{suite, {env, 123}}.\n", fun(Path) ->
          ?assertMatch({error, {bad_optfile, _, {invalid_env, 123}}},
                       noisegate_settings:read_optfile(Path))
      end) end},
     {"{env, Var, Default} uses the default when the variable is unset or empty",
      fun() ->
          without_env("NOISEGATE_TEST_SUITE_DEFAULT", fun() ->
              with_file("{suite, {env, \"NOISEGATE_TEST_SUITE_DEFAULT\", aesgcm_sha256_25519_mlkem768}}.\n", fun(Path) ->
                  {ok, Settings} = noisegate_settings:read_optfile(Path),
                  ?assertEqual(aesgcm_sha256_25519_mlkem768, maps:get("suite", Settings)),
                  {ok, Parsed} = noisegate_settings:parse(#{optfile => Path}),
                  ?assertEqual(aesgcm_sha256_25519_mlkem768, maps:get(suite, Parsed)),
                  true = os:putenv("NOISEGATE_TEST_SUITE_DEFAULT", ""),
                  {ok, Empty} = noisegate_settings:read_optfile(Path),
                  ?assertEqual(aesgcm_sha256_25519_mlkem768, maps:get("suite", Empty)),
                  true = os:putenv("NOISEGATE_TEST_SUITE_DEFAULT", "aesgcm_sha256_25519_mlkem768"),
                  {ok, Set} = noisegate_settings:read_optfile(Path),
                  ?assertEqual("aesgcm_sha256_25519_mlkem768", maps:get("suite", Set))
              end)
          end)
      end},
     {"{env, Var, Default} items expand inside lists",
      fun() ->
          without_env("NOISEGATE_TEST_KEYS_DEFAULT", fun() ->
              with_file("{authorized_keys, [{\"a@host\", \"QUJD\"},\n"
                         "                   {env, \"NOISEGATE_TEST_KEYS_DEFAULT\", \"c@host R1VG\"}]}.\n", fun(Path) ->
                  {ok, Settings} = noisegate_settings:read_optfile(Path),
                  ?assertEqual([{"a@host", "QUJD"}, "c@host R1VG"],
                               maps:get("authorized_keys", Settings)),
                  true = os:putenv("NOISEGATE_TEST_KEYS_DEFAULT", "d@host REVH\n"),
                  {ok, Set} = noisegate_settings:read_optfile(Path),
                  ?assertEqual([{"a@host", "QUJD"}, "d@host REVH\n"],
                               maps:get("authorized_keys", Set))
              end)
          end)
      end},
     {"{env, Var, Default} defaults may nest",
      fun() ->
          without_env("NOISEGATE_TEST_NESTED_A", fun() ->
              without_env("NOISEGATE_TEST_NESTED_B", fun() ->
                  with_file("{suite, {env, \"NOISEGATE_TEST_NESTED_A\",\n"
                             "              {env, \"NOISEGATE_TEST_NESTED_B\", aesgcm_sha256_25519_mlkem768}}}.\n", fun(Path) ->
                      {ok, Settings} = noisegate_settings:read_optfile(Path),
                      ?assertEqual(aesgcm_sha256_25519_mlkem768, maps:get("suite", Settings)),
                      true = os:putenv("NOISEGATE_TEST_NESTED_B", "aesgcm_sha256_25519_mlkem768"),
                      {ok, Set} = noisegate_settings:read_optfile(Path),
                      ?assertEqual("aesgcm_sha256_25519_mlkem768", maps:get("suite", Set))
                  end)
              end)
          end)
      end}].

file_value_test_() ->
    [{"{file, Path} reads the file content, trailing newlines stripped",
      fun() ->
      KeysPath = "/tmp/noisegate_keys_file_test_" ++ integer_to_list(erlang:unique_integer([positive])),
      ok = file:write_file(KeysPath, "a@host QUJD\nb@host REVG\n"),
      try with_file("{authorized_keys, {file, \"" ++ KeysPath ++ "\"}}.\n", fun(Path) ->
          {ok, Settings} = noisegate_settings:read_optfile(Path),
          ?assertEqual("a@host QUJD\nb@host REVG", maps:get("authorized_keys", Settings))
      end)
      after file:delete(KeysPath) end
      end},
     {"{file, Path} works as a list item",
      fun() ->
          KeysPath = "/tmp/noisegate_keys_item_test_" ++ integer_to_list(erlang:unique_integer([positive])),
          ok = file:write_file(KeysPath, "c@host R1VG"),
          try with_file("{authorized_keys, [{\"a@host\", \"QUJD\"}, {file, \"" ++ KeysPath ++ "\"}]}.\n", fun(Path) ->
              {ok, Settings} = noisegate_settings:read_optfile(Path),
              ?assertEqual([{"a@host", "QUJD"}, "c@host R1VG"],
                           maps:get("authorized_keys", Settings))
          end)
          after file:delete(KeysPath) end
      end},
     {"{file, Path} composes as an {env, Var, Default} fallback",
      fun() ->
          KeysPath = "/tmp/noisegate_suite_file_test_" ++ integer_to_list(erlang:unique_integer([positive])),
          ok = file:write_file(KeysPath, "aesgcm_sha256_25519_mlkem768\n"),
          try
              without_env("NOISEGATE_TEST_FILE_SUITE", fun() ->
                  with_file("{suite, {env, \"NOISEGATE_TEST_FILE_SUITE\", {file, \"" ++ KeysPath ++ "\"}}}.\n", fun(Path) ->
                      {ok, Settings} = noisegate_settings:read_optfile(Path),
                      ?assertEqual("aesgcm_sha256_25519_mlkem768", maps:get("suite", Settings)),
                      {ok, Parsed} = noisegate_settings:parse(#{optfile => Path}),
                      ?assertEqual(aesgcm_sha256_25519_mlkem768, maps:get(suite, Parsed))
                  end)
              end)
          after file:delete(KeysPath) end
      end},
     {"a missing file fails",
      fun() -> with_file("{suite, {file, \"/noisegate/no/such/file.txt\"}}.\n", fun(Path) ->
          ?assertMatch({error, {bad_optfile, _, {file_error, "/noisegate/no/such/file.txt"}}},
                       noisegate_settings:read_optfile(Path))
      end) end},
     {"a non-string path is rejected",
      fun() -> with_file("{suite, {file, 123}}.\n", fun(Path) ->
          ?assertMatch({error, {bad_optfile, _, {invalid_file, 123}}},
                       noisegate_settings:read_optfile(Path))
      end) end},
     {"the file path may come from the environment",
      fun() ->
          KeysPath = "/tmp/noisegate_dynpath_test_" ++ integer_to_list(erlang:unique_integer([positive])),
          ok = file:write_file(KeysPath, "a@host QUJD\n"),
          try
              with_env("NOISEGATE_TEST_KEYS_PATH", KeysPath, fun() ->
                  with_file("{authorized_keys, {file, {env, \"NOISEGATE_TEST_KEYS_PATH\"}}}.\n", fun(Path) ->
                      {ok, Settings} = noisegate_settings:read_optfile(Path),
                      ?assertEqual("a@host QUJD", maps:get("authorized_keys", Settings))
                  end)
              end)
          after file:delete(KeysPath) end
      end},
     {"a dynamic path may have a default",
      fun() ->
          KeysPath = "/tmp/noisegate_dynpath_def_test_" ++ integer_to_list(erlang:unique_integer([positive])),
          ok = file:write_file(KeysPath, "b@host REVG\n"),
          try
              without_env("NOISEGATE_TEST_KEYS_PATH2", fun() ->
                  with_file("{authorized_keys, {file, {env, \"NOISEGATE_TEST_KEYS_PATH2\", \"" ++ KeysPath ++ "\"}}}.\n", fun(Path) ->
                      {ok, Settings} = noisegate_settings:read_optfile(Path),
                      ?assertEqual("b@host REVG", maps:get("authorized_keys", Settings)),
                      true = os:putenv("NOISEGATE_TEST_KEYS_PATH2", "/noisegate/no/such/keys"),
                      ?assertMatch({error, {bad_optfile, _, {file_error, "/noisegate/no/such/keys"}}},
                                   noisegate_settings:read_optfile(Path))
                  end)
              end)
          after file:delete(KeysPath) end
      end},
     {"a dynamic path with no value fails",
      fun() ->
          without_env("NOISEGATE_TEST_KEYS_PATH3", fun() ->
              with_file("{authorized_keys, {file, {env, \"NOISEGATE_TEST_KEYS_PATH3\"}}}.\n", fun(Path) ->
                  ?assertMatch({error, {bad_optfile, _,
                                        {file_error, {env, "NOISEGATE_TEST_KEYS_PATH3"}}}},
                               noisegate_settings:read_optfile(Path))
              end)
          end)
      end},
     {"multi-line authorized keys from a file parse end to end",
      fun() ->
          KeysPath = "/tmp/noisegate_keys_parse_test_" ++ integer_to_list(erlang:unique_integer([positive])),
          ok = file:write_file(KeysPath, "a@host QUJD\nb@host REVG\n"),
          try with_file("{authorized_keys, {file, \"" ++ KeysPath ++ "\"}}.\n", fun(Path) ->
              {ok, Settings} = noisegate_settings:parse(#{optfile => Path}),
              ?assertEqual("a@host QUJD\nb@host REVG",
                           maps:get(authorized_keys, maps:get(key_options, Settings)))
          end)
          after file:delete(KeysPath) end
      end}].

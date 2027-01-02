-module(noisegate_replay_tests).

-include_lib("eunit/include/eunit.hrl").

replay_cache_limit_test() ->
    reset_table(),
    Now = erlang:monotonic_time(millisecond),
    ?assertEqual(ok, noisegate_replay:claim(noisegate_replay, <<"mac1">>, Now + 1000, Now, 1)),
    ?assertEqual({error, replay_cache_full},
                 noisegate_replay:claim(noisegate_replay, <<"mac2">>, Now + 1000, Now, 1)).

expired_entries_are_purged_before_admission_test() ->
    reset_table(),
    Now = erlang:monotonic_time(millisecond),
    ?assertEqual(ok, noisegate_replay:claim(noisegate_replay, <<"expired">>, Now - 1, Now, 1)),
    ?assertEqual(ok, noisegate_replay:claim(noisegate_replay, <<"live">>, Now + 1000, Now, 1)),
    ?assertEqual(ok, noisegate_replay:claim(noisegate_replay, <<"expired">>, Now + 1000, Now, 2)),
    ?assertEqual({error, replay},
                 noisegate_replay:claim(noisegate_replay, <<"live">>, Now + 1000, Now, 1)).

purge_removes_expired_entries_test() ->
    reset_table(),
    Now = erlang:monotonic_time(millisecond),
    ?assertEqual(ok, noisegate_replay:claim(noisegate_replay, <<"expired">>, Now - 1, Now, 1)),
    ?assertEqual(1, noisegate_replay:purge(Now)),
    ?assertEqual(0, noisegate_replay:purge(Now)).

concurrent_admission_is_bounded_test() ->
    TableName = list_to_atom("noisegate_replay_test_" ++
                             integer_to_list(erlang:unique_integer([positive]))),
    ets:new(TableName, [set, public, named_table, {write_concurrency, true}]),
    true = ets:insert(TableName, {table_created, erlang:monotonic_time(millisecond)}),
    Handle = {table, TableName},
    Now = erlang:monotonic_time(millisecond),
    try
        Parent = self(),
        Pids = [spawn(fun() ->
                              Result = noisegate_replay:claim(Handle, <<"mac", (integer_to_binary(N))/binary>>, Now + 1000, Now, 1),
                              Parent ! {replay_result, Result}
                      end) || N <- lists:seq(1, 20)],
        Results = [receive {replay_result, Result} -> Result end || _ <- Pids],
        ?assertEqual(1, length([ok || ok <- Results])),
        ?assertEqual(19, length([{error, replay_cache_full} ||
                                  {error, replay_cache_full} <- Results]))
    after
        ets:delete(TableName)
    end.

reset_table() ->
    case ets:whereis(noisegate_replay_cache) of
        undefined -> ok;
        _ -> ets:delete(noisegate_replay_cache)
    end,
    ok = noisegate_replay:create_table().

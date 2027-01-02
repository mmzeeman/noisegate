-module(noisegate_limit_tests).

-include_lib("eunit/include/eunit.hrl").

capacity_and_release_test() ->
    Limit = 16,
    Handle = noisegate_limit:new(Limit),
    Parent = self(),
    Opts = #{max_pending => Limit, limit_handle => Handle},
    Pids = [spawn(fun() ->
                          Parent ! {acquired, noisegate_limit:acquire(Opts)},
                          receive stop -> ok end
                  end)
            || _ <- lists:seq(1, 200)],
    Results = [receive {acquired, Result} -> Result end || _ <- lists:seq(1, 200)],
    ?assertEqual(Limit, length([ok || ok <- Results])),
    ?assertEqual(200 - Limit,
                 length([busy || {error, busy} <- Results])),
    [Pid ! stop || Pid <- Pids],
    [ok = wait_acquire(Opts, 100) || _ <- lists:seq(1, Limit)],
    ?assertEqual({error, busy}, noisegate_limit:acquire(Opts)),
    [ok = noisegate_limit:release(Handle) || _ <- lists:seq(1, Limit)],
    ?assertEqual(ok, noisegate_limit:acquire(Opts)),
    ?assertEqual(ok, noisegate_limit:release(Handle)).

killed_holder_frees_slot_test() ->
    Opts = #{limit_handle => noisegate_limit:new(1)},
    Parent = self(),
    {Pid, Monitor} = spawn_monitor(fun() ->
                                           Parent ! {acquired, noisegate_limit:acquire(Opts)},
                                           receive stop -> ok end
                                   end),
    receive {acquired, Result} -> ?assertEqual(ok, Result) end,
    ?assertEqual({error, busy}, noisegate_limit:acquire(Opts)),
    exit(Pid, kill),
    receive {'DOWN', Monitor, process, Pid, killed} -> ok end,
    ?assertEqual(ok, wait_acquire(Opts, 100)),
    ?assertEqual(ok, noisegate_limit:release(Opts)).

%% The slot of a dead process is freed asynchronously.
wait_acquire(Opts, Retries) ->
    case noisegate_limit:acquire(Opts) of
        {error, busy} when Retries > 0 ->
            timer:sleep(10),
            wait_acquire(Opts, Retries - 1);
        Result ->
            Result
    end.

release_zero_api_test() ->
    Handle = noisegate_limit:new(1),
    Opts = #{limit_handle => Handle},
    ?assertEqual(ok, noisegate_limit:acquire(Opts)),
    ?assertEqual({error, busy}, noisegate_limit:acquire(Opts)),
    ?assertEqual(ok, noisegate_limit:release()),
    ?assertEqual(ok, noisegate_limit:acquire(Opts)),
    ?assertEqual(ok, noisegate_limit:release()).

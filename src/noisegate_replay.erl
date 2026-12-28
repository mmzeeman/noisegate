%% @author Maas-Maarten Zeeman <mmzeeman@xs4all.nl>
%% @copyright 2026 Maas-Maarten Zeeman
%% @doc Replay cache for handshake flight 1 Mac1 values.
%% @end

%% Copyright 2026 Maas-Maarten Zeeman <mmzeeman@xs4all.nl>
%%
%% Licensed under the Apache License, Version 2.0 (the "License");
%% you may not use this file except in compliance with the License.
%% You may obtain a copy of the License at
%%
%%     http://www.apache.org/licenses/LICENSE-2.0
%%
%% Unless required by applicable law or agreed to in writing, software
%% distributed under the License is distributed on an "AS IS" BASIS,
%% WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
%% See the License for the specific language governing permissions and
%% limitations under the License.

-module(noisegate_replay).

%% A public ETS table with write_concurrency, owned by `noisegate_dist_sup'
%% and created next to the config table. Handshake processes are short-lived
%% and must not own it.
%%
%% `claim(Handle, Mac1, ExpiresAt, Now, Max)' serializes admission per local
%% table, purges expired entries, and atomically claims a free slot. `release'
%% removes an entry when a handshake fails after the claim, so failed
%% handshakes do not fill the cache.
%%
%% Expired entries are purged periodically and when the table is full. A full
%% table of live entries fails closed.
%%
%% The handle is passed in `Opts' (like `limit_handle'), so tests run without
%% distribution. A missing table fails closed.

-export([
    create_table/0,
    claim/5,
    release/2,
    purge/1,
    table_created/1
]).

-define(TABLE, noisegate_replay_cache).
-define(CREATED_KEY, table_created).
-define(LOCK_KEY, replay_admission_lock).

%% Creates the replay cache table. Called from `noisegate_dist_sup:init/1'.
-spec create_table() -> ok.
create_table() ->
    case ets:whereis(?TABLE) of
        undefined ->
            _ = ets:new(?TABLE, [set, public, named_table, {write_concurrency, true}]),
            true = ets:insert(?TABLE, {?CREATED_KEY, erlang:monotonic_time(millisecond)}),
            ok;
        _ ->
            ok
    end.

%% Atomically claims a Mac1 value. Returns `ok' on success, `{error, replay}'
%% when the value is already present, or `{error, replay_cache_full}' when the
%% table is full (after purging expired entries).
-spec claim(Handle, Mac1, ExpiresAt, Now, Max) ->
          ok | {error, replay | replay_cache_full} when
      Handle :: term(),
      Mac1 :: binary(),
      ExpiresAt :: integer(),
      Now :: integer(),
      Max :: pos_integer().
claim(Handle, Mac1, ExpiresAt, Now, Max) ->
    case table_exists(Handle) of
        false ->
            {error, replay_cache_full};
        true ->
            T = table(Handle),
            with_admission_lock(T,
                                fun() -> claim_locked(T, Mac1, ExpiresAt,
                                                       Now, Max)
                                end)
    end.

%% Releases a claimed Mac1 value (handshake failed after the claim).
-spec release(Handle, Mac1) -> ok when
      Handle :: term(),
      Mac1 :: binary().
release(Handle, Mac1) ->
    case table_exists(Handle) of
        true -> ets:delete(table(Handle), Mac1), ok;
        false -> ok
    end.

%% Purges expired entries. Returns the number of purged entries.
-spec purge(Now) -> non_neg_integer() when Now :: integer().
purge(Now) ->
    case ets:whereis(?TABLE) of
        undefined ->
            0;
        _ ->
            purge_table(?TABLE, Now)
    end.

%% Returns the monotonic time when the table was created.
-spec table_created(term()) -> {ok, integer()} | {error, not_found}.
table_created(Handle) ->
    case table_exists(Handle) of
        false ->
            {error, not_found};
        true ->
            case ets:lookup(table(Handle), ?CREATED_KEY) of
                [{?CREATED_KEY, Created}] -> {ok, Created};
                [] -> {error, not_found}
            end
    end.

%%
%% Internal helpers
%%

table_exists(Handle) ->
    T = table(Handle),
    ets:whereis(T) =/= undefined.

table({table, Name}) when is_atom(Name) ->
    Name;
table(_Handle) ->
    ?TABLE.

claim_locked(T, Mac1, ExpiresAt, Now, Max) ->
    _ = purge_table(T, Now),
    case ets:lookup(T, Mac1) of
        [{Mac1, _}] ->
            {error, replay};
        [] ->
            case live_entries(T) >= Max of
                true ->
                    {error, replay_cache_full};
                false ->
                    true = ets:insert_new(T, {Mac1, ExpiresAt}),
                    ok
            end
    end.

with_admission_lock(T, Fun) ->
    acquire_admission_lock(T),
    try
        Fun()
    after
        ets:delete_object(T, {?LOCK_KEY, self()})
    end.

acquire_admission_lock(T) ->
    case ets:insert_new(T, {?LOCK_KEY, self()}) of
        true ->
            ok;
        false ->
            wait_for_admission_lock(T)
    end.

wait_for_admission_lock(T) ->
    case ets:lookup(T, ?LOCK_KEY) of
        [] ->
            acquire_admission_lock(T);
        [{?LOCK_KEY, Owner}] when Owner =:= self() ->
            ok;
        [{?LOCK_KEY, Owner}] ->
            Ref = erlang:monitor(process, Owner),
            receive
                {'DOWN', Ref, process, Owner, _} ->
                    ets:delete_object(T, {?LOCK_KEY, Owner}),
                    acquire_admission_lock(T)
            after 1 ->
                erlang:demonitor(Ref, [flush]),
                acquire_admission_lock(T)
            end
    end.

purge_table(T, Now) ->
    ets:select_delete(T,
                      [{{'$1', '$2'},
                        [{is_binary, '$1'}, {'=<', '$2', Now}],
                        [true]}]).

live_entries(T) ->
    ets:select_count(T, [{{'$1', '$2'},
                          [{is_binary, '$1'}],
                          [true]}]).

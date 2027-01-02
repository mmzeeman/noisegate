%% @author MM Zeeman <mm@z33m4n.nl>
%% @copyright 2026 MM Zeeman
%% @doc Process-free admission control for pending handshakes.
%% @end

%% Copyright 2026 MM Zeeman <mm@z33m4n.nl>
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

-module(noisegate_limit).

-export([new/1, acquire/1, release/0, release/1]).
-export_type([handle/0]).

-opaque handle() :: {noisegate_limit, pos_integer(), atomics:atomics_ref()}.
-define(ACQUISITIONS, {?MODULE, acquisitions}).

%% Creates a counters handle with a fixed maximum number of pending handshakes.
-spec new(pos_integer()) -> handle().
new(Limit) when is_integer(Limit), Limit > 0 ->
    {noisegate_limit, Limit, atomics:new(1, [])}.

%% Acquires one pending-handshake slot. The carrier passes a limit_handle in Opts.
%% The slot belongs to the calling process: it is freed by release/0,1 from that
%% process, or when that process dies (also when it is killed, which skips any
%% `after' clause).
-spec acquire(map()) -> ok | {error, busy}.
acquire(Opts) when is_map(Opts) ->
    case handle(Opts) of
        {ok, {noisegate_limit, HandleLimit, Ref} = Handle} ->
            case maps:get(max_pending, Opts, HandleLimit) of
                Limit when is_integer(Limit), Limit > 0 ->
                    start_guard(Handle, Ref, Limit);
                _ ->
                    {error, busy}
            end;
        error ->
            {error, busy}
    end;
acquire(_) ->
    {error, busy}.

%% Releases the caller's most recently acquired slot.
-spec release() -> ok.
release() ->
    case acquisitions() of
        [{Handle, _Guard} | _] -> release(Handle);
        [] -> ok
    end.

%% Releases one slot of this handle held by the caller. Does nothing when the
%% caller holds none.
-spec release(map() | handle()) -> ok.
release(Opts) when is_map(Opts) ->
    case handle(Opts) of
        {ok, Handle} -> release(Handle);
        error -> ok
    end;
release({noisegate_limit, _Limit, _Ref} = Handle) ->
    case lists:keytake(Handle, 1, acquisitions()) of
        {value, {Handle, Guard}, Rest} ->
            _ = put(?ACQUISITIONS, Rest),
            stop_guard(Guard);
        false ->
            ok
    end.

acquisitions() ->
    case get(?ACQUISITIONS) of
        undefined -> [];
        Acquisitions -> Acquisitions
    end.

%% The guard reserves the slot itself and monitors the caller, so there is no
%% moment at which the caller can die while holding an unwatched slot.
start_guard(Handle, Ref, Limit) ->
    Owner = self(),
    {Guard, Monitor} = spawn_monitor(fun() -> guard(Owner, Ref, Limit) end),
    receive
        {Guard, ok} ->
            erlang:demonitor(Monitor, [flush]),
            _ = put(?ACQUISITIONS, [{Handle, Guard} | acquisitions()]),
            ok;
        {Guard, {error, busy} = Error} ->
            erlang:demonitor(Monitor, [flush]),
            Error;
        {'DOWN', Monitor, process, Guard, _Reason} ->
            {error, busy}
    end.

guard(Owner, Ref, Limit) ->
    OwnerMonitor = erlang:monitor(process, Owner),
    case reserve(Ref, Limit) of
        ok ->
            Owner ! {self(), ok},
            receive
                {release, Owner, Tag} ->
                    atomics:sub(Ref, 1, 1),
                    Owner ! {Tag, released};
                {'DOWN', OwnerMonitor, process, Owner, _Reason} ->
                    atomics:sub(Ref, 1, 1)
            end;
        {error, busy} = Error ->
            Owner ! {self(), Error}
    end.

%% Synchronous, so the slot is free when release returns.
stop_guard(Guard) ->
    Monitor = erlang:monitor(process, Guard),
    Guard ! {release, self(), Monitor},
    receive
        {Monitor, released} ->
            erlang:demonitor(Monitor, [flush]),
            ok;
        {'DOWN', Monitor, process, Guard, _Reason} ->
            ok
    end.

handle(Opts) ->
    case maps:find(limit_handle, Opts) of
        {ok, {noisegate_limit, Limit, _Ref} = Handle}
          when is_integer(Limit), Limit > 0 ->
            {ok, Handle};
        {ok, _} ->
            error;
        error ->
            case noisegate_dist_config:limit_handle() of
                {ok, {noisegate_limit, Limit, _Ref} = Handle}
                  when is_integer(Limit), Limit > 0 ->
                    {ok, Handle};
                _ ->
                    error
            end
    end.

reserve(Ref, Limit) ->
    Current = atomics:get(Ref, 1),
    case Current >= Limit of
        true ->
            {error, busy};
        false ->
            case atomics:compare_exchange(Ref, 1, Current, Current + 1) of
                ok -> ok;
                _ -> reserve(Ref, Limit)
            end
    end.

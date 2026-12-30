%% @author Maas-Maarten Zeeman <mmzeeman@xs4all.nl>
%% @copyright 2026 Maas-Maarten Zeeman
%% @doc Config server, which manages the configuration.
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

-module(noisegate_dist_config).
-behaviour(gen_server).

-export([
    create_config_table/0,
    load_settings/0,
    start_link/0,
    configure_node/1,
    get/1,
    connection_settings/0,
    key_info/0,
    node_name/0,
    limit_handle/0,
    replay_handle/0
]).

-export([init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2, code_change/3]).

-define(TABLE, noisegate_dist_config).

-record(state, {
    key_info = undefined
}).

create_config_table() ->
    _ = ets:new(?TABLE, [set, public, named_table, {read_concurrency, true}]).

load_settings() ->
    case noisegate_settings:parse() of
        {ok, Parsed} ->
            LimitHandle = noisegate_limit:new(maps:get(max_pending, Parsed)),
            ReplayHandle = noisegate_replay,
            Values = maps:merge(maps:without([key_options, hs_opts], Parsed),
                                maps:get(hs_opts, Parsed)),
            Published = maps:merge(Values, maps:get(key_options, Parsed)),
            true = ets:insert(?TABLE, [{limit_handle, LimitHandle},
                                       {replay_handle, ReplayHandle} |
                                       maps:to_list(Published)]),
            ok;
        {error, Reason} ->
            logger:error("noisegate distribution settings are invalid: ~p",
                         [Reason]),
            {error, Reason}
    end.

start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

configure_node(NodeName) ->
    call({configure_node, NodeName}).

get(Key) ->
    table_value(Key).

connection_settings() ->
    BaseKeys = [node_name, fingerprint, send_timeout_ms,
                sender_policy, receiver_policy],
    HandshakeKeys = [handshake_timeout_ms, send_timeout_ms, max_pending, suite,
                     accept_suites, own_name, node_name, limit_handle,
                     clock_skew_ms, replay_cache_max, replay_handle],
    case setting_values(lists:usort(BaseKeys ++ HandshakeKeys)) of
        {ok, Values} ->
            case optional_setting_values([dir, generate, authorized_dirs,
                                          authorized_keys]) of
                {ok, KeyOptions} ->
                    HsOpts = maps:merge(maps:with(HandshakeKeys, Values),
                                        KeyOptions),
                    {ok, (maps:with(BaseKeys, Values))#{hs_opts => HsOpts}};
                {error, _} = Error ->
                    Error
            end;
        {error, _} = Error ->
            Error
    end.

key_info() ->
    call(key_info).

node_name() ->
    table_value(node_name).

limit_handle() ->
    table_value(limit_handle).

replay_handle() ->
    table_value(replay_handle).

init([]) ->
    %% Sensitive limits tracing and process_info exposure, but does not hide
    %% this state from sys:get_state/1.
    process_flag(sensitive, true),

    State0 = #state{},
    case current_node_name() of
        undefined ->
            {ok, State0};
        NodeName ->
            case load_node(NodeName, State0) of
                {ok, State1} -> {ok, State1};
                {error, Reason} ->
                    logger:error("noisegate distribution config failed: ~p",
                                 [Reason]),
                    {stop, Reason}
            end
    end.

handle_call({configure_node, NodeName}, _From, State) ->
    case {table_value(node_name), State#state.key_info} of
        {{ok, NodeName}, KeyInfo} when KeyInfo =/= undefined ->
            {reply, ok, State};
        _ ->
            case load_node(NodeName, State) of
                {ok, State1} ->
                    {reply, ok, State1};
                {error, Reason} ->
                    {reply, {error, Reason}, State}
            end
    end;
handle_call(key_info, _From, #state{key_info = undefined} = State) ->
    {reply, {error, not_ready}, State};
handle_call(key_info, _From, #state{key_info = KeyInfo} = State) ->
    {reply, {ok, KeyInfo}, State};
handle_call(_Request, _From, State) ->
    {reply, {error, bad_request}, State}.

handle_cast(_Request, State) ->
    {noreply, State}.

handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
    ok.

code_change(_OldVersion, State, _Extra) ->
    {ok, State}.

load_node(NodeName, State) ->
    case optional_setting_values([dir, key_file, generate, authorized_dirs,
                                  authorized_keys]) of
        {ok, Options} ->
            load_node_key(NodeName, Options#{node_name => NodeName}, State);
        {error, _} = Error ->
            Error
    end.

load_node_key(NodeName, KeyOptions0, State) ->
    {ok, Suite} = table_value(suite),
    KeyOptions = KeyOptions0#{suite => Suite},
    maybe
        {ok, KeyInfo} ?= noisegate_keys:load_or_generate(NodeName, KeyOptions),
        NodeCurve = noisegate_keys:curve(KeyInfo),
        ok ?= noisegate_keys:check_authorized_curves(NodeCurve, KeyOptions),
        Fingerprint = noisegate_keys:fingerprint(KeyInfo),
        true = ets:insert(?TABLE, [{node_name, NodeName},
                                   {own_name, NodeName},
                                   {fingerprint, Fingerprint}]),
        {ok, AcceptSuites} = table_value(accept_suites),
        logger:notice("noisegate_dist: suite=~p accept_suites=~p curve=~p fingerprint=~ts",
                      [Suite, AcceptSuites, NodeCurve, Fingerprint]),
        {ok, State#state{key_info = KeyInfo}}
    else
        {error, {curve_mismatch, Path, KeyCurve, SuiteCurve}} = Error ->
            logger:error("noisegate_dist: the configured suite ~tp needs a ~ts key, "
                         "but ~ts is a ~ts key",
                         [Suite, noisegate_key_type:token(SuiteCurve), Path,
                          noisegate_key_type:token(KeyCurve)]),
            Error;
        {error, _} = Error ->
            Error
    end.

current_node_name() ->
    case node() of
        nonode@nohost -> undefined;
        Node -> atom_to_binary(Node, utf8)
    end.

table_value(Key) ->
    try ets:lookup(?TABLE, Key) of
        [{Key, Value}] -> {ok, Value};
        [] -> {error, not_ready}
    catch
        error:badarg -> {error, not_ready}
    end.

setting_values(Keys) ->
    lists:foldl(
      fun(Key, {ok, Acc}) ->
              case table_value(Key) of
                  {ok, Value} -> {ok, Acc#{Key => Value}};
                  {error, _} = Error -> Error
              end;
         (_Key, {error, _} = Error) ->
              Error
      end, {ok, #{}}, Keys).

optional_setting_values(Keys) ->
    try
        Values = lists:foldl(
                   fun(Key, Acc) ->
                           case ets:lookup(?TABLE, Key) of
                               [{Key, Value}] -> Acc#{Key => Value};
                               [] -> Acc
                           end
                   end, #{}, Keys),
        {ok, Values}
    catch
        error:badarg -> {error, not_ready}
    end.

call(Request) ->
    case whereis(?MODULE) of
        undefined ->
            {error, not_ready};
        _Pid ->
            try gen_server:call(?MODULE, Request, infinity) of
                Reply -> Reply
            catch
                exit:{noproc, _} -> {error, not_ready};
                exit:{normal, _} -> {error, not_ready}
            end
    end.

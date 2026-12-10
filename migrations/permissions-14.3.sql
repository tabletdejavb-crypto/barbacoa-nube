CREATE OR REPLACE FUNCTION bm_private.pos_access(p_token text, p_action text, p_expected bigint, p_request uuid, p_data jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare a bm_private.pos_accounts%rowtype; s bm_private.pos_state%rowtype; aid uuid; h bytea;
begin
 if p_token is null or p_token !~ '^[0-9a-f]{64}$' then return jsonb_build_object('status','denied');end if;
 h:=extensions.digest(p_token,'sha256');
 select account_id into aid from bm_private.pos_sessions where token_hash=h and not revoked and expires_at>now();
 if not found then return jsonb_build_object('status','denied');end if;
 select * into a from bm_private.pos_accounts where id=aid for update;
 if not found or not a.active or a.locked or (a.expires_at is not null and a.expires_at<=now()) or cardinality(a.permissions)=0 or not exists(select 1 from bm_private.pos_sessions where token_hash=h and not revoked and expires_at>now()) then return jsonb_build_object('status','denied');end if;
 if p_action='logout' then update bm_private.pos_sessions set revoked=true where token_hash=h;return jsonb_build_object('status','ok');end if;
 select * into strict s from bm_private.pos_state where workspace_id=a.workspace_id for update;
 if p_action='read' then null;
 elsif p_action='claim' then
 if s.revision is distinct from p_expected or (s.writer_id is not null and s.writer_id<>a.id) then return jsonb_build_object('status','conflict');end if;
 update bm_private.pos_state set writer_id=a.id where workspace_id=a.workspace_id returning * into s;
 elsif p_action='release' or p_action='recover' then
 if s.revision is distinct from p_expected or (p_action='release' and s.writer_id is distinct from a.id) or (p_action='recover' and a.role<>'admin') then return jsonb_build_object('status','conflict');end if;
 update bm_private.pos_state set writer_id=null where workspace_id=a.workspace_id returning * into s;
 elsif p_action='save' then
 if s.writer_id is distinct from a.id then return jsonb_build_object('status','conflict');end if;
 if p_request is null or p_expected is null or p_expected<0 then return jsonb_build_object('status','invalid');end if;
 if s.revision=p_expected+1 and s.last_request=p_request then return jsonb_build_object('status','saved','revision',s.revision);end if;
 if s.revision<>p_expected then return jsonb_build_object('status','conflict');end if;
 if (jsonb_typeof(p_data)='object' and jsonb_typeof(p_data->'sales')='array' and jsonb_typeof(p_data->'cashDays')='object' and jsonb_typeof(p_data->'prices')='object' and jsonb_typeof(p_data->'inventory')='object' and octet_length(p_data::text)<=4000000) is not true then return jsonb_build_object('status','invalid');end if;
 update bm_private.pos_state set revision=revision+1,data=p_data,last_request=p_request,updated_at=clock_timestamp() where workspace_id=a.workspace_id returning * into s;
 insert into bm_private.pos_revisions(workspace_id,revision,request_id,account_id,data) values(a.workspace_id,s.revision,p_request,a.id,p_data);
 return jsonb_build_object('status','saved','revision',s.revision);
 else return jsonb_build_object('status','invalid');end if;
 return jsonb_build_object('status','ok','alias',a.alias,'role',a.role,'writer',coalesce(s.writer_id=a.id,false),'writer_alias',(select alias from bm_private.pos_accounts where id=s.writer_id),'revision',s.revision,'data',s.data,'last_request',s.last_request,'updated_at',s.updated_at);
end $function$;
CREATE OR REPLACE FUNCTION bm_private.pos_scoped_login(p_workspace uuid, p_alias text, p_pin text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r jsonb; a bm_private.pos_accounts%rowtype; t text;
begin
 if length(coalesce(p_alias,''))>24 or length(coalesce(p_pin,''))>12 then return jsonb_build_object('status','denied');end if;
 r:=bm_private.pos_check_pin(p_workspace,p_alias,p_pin);
 if r->>'status'<>'verified' then return r;end if;
 select * into strict a from bm_private.pos_accounts where id=(r->>'account_id')::uuid;
 if cardinality(a.permissions)=0 then return jsonb_build_object('status','limited');end if;
 t:=encode(extensions.gen_random_bytes(32),'hex');
 insert into bm_private.pos_sessions(token_hash,account_id,expires_at) values(extensions.digest(t,'sha256'),a.id,least(now()+interval '12 hours',coalesce(a.expires_at,now()+interval '12 hours')));
 return jsonb_build_object('status','ok','token',t,'alias',a.alias,'role',a.role,'permissions',to_jsonb(a.permissions));
end $function$;
CREATE OR REPLACE FUNCTION bm_private.pos_multi_guard_core(p_token text, p_action text, p_expected bigint, p_request uuid, p_data jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare access jsonb; a bm_private.pos_accounts%rowtype; s bm_private.pos_state%rowtype; prior bigint; clean jsonb;
begin
 if p_action in ('read','logout') then return bm_private.pos_multi(p_token,p_action,p_expected,p_request,p_data);end if;
 if p_action not in ('save','reset') or p_action is null then return jsonb_build_object('status','invalid');end if;
 access:=bm_private.pos_access(p_token,'read',null,null,null);
 if access->>'status' is distinct from 'ok' then return access;end if;
 select ac.* into strict a from bm_private.pos_sessions ss join bm_private.pos_accounts ac on ac.id=ss.account_id where ss.token_hash=extensions.digest(p_token,'sha256');
 select * into strict s from bm_private.pos_state where workspace_id=a.workspace_id for update;
 if p_action='reset' then
  if a.role<>'admin' then return jsonb_build_object('status','denied');end if;
  select revision into prior from bm_private.pos_revisions where workspace_id=a.workspace_id and request_id=p_request and account_id=a.id;
  if found then return jsonb_build_object('status','saved','revision',prior);end if;
  if p_expected is distinct from s.revision or s.data is null or jsonb_array_length(coalesce(s.data->'pendingOrders','[]'::jsonb))>0 then return jsonb_build_object('status','conflict');end if;
  clean:=s.data||'{"sales":[],"cashDays":{},"stockLog":[],"cancelledSales":[],"pendingOrders":[]}'::jsonb;
  return bm_private.pos_multi(p_token,'save',p_expected,p_request,clean);
 end if;
 -- Prevent ordinary cashier saves from silently removing sales or cash days.
 -- A normal cancellation must retain the sale in the cancellation history.
 if a.role<>'admin' and s.data is not null and p_expected=s.revision and (
 exists(select 1 from jsonb_array_elements(s.data->'sales') x where not exists(select 1 from jsonb_array_elements(coalesce(p_data->'sales','[]'::jsonb)) y where y->>'id'=x->>'id') and not exists(select 1 from jsonb_array_elements(coalesce(p_data->'cancelledSales','[]'::jsonb)) y where y->>'id'=x->>'id'))
 or exists(select 1 from jsonb_object_keys(s.data->'cashDays') k where not(coalesce(p_data->'cashDays','{}'::jsonb) ? k))
 or exists(select 1 from jsonb_array_elements(coalesce(s.data->'cancelledSales','[]'::jsonb)) x where not exists(select 1 from jsonb_array_elements(coalesce(p_data->'cancelledSales','[]'::jsonb)) y where y->>'id'=x->>'id'))
 ) then return jsonb_build_object('status','denied');end if;
 return bm_private.pos_multi(p_token,p_action,p_expected,p_request,p_data);
end $function$;
CREATE OR REPLACE FUNCTION bm_private.pos_queued_sale_core(p_token text, p_expected bigint, p_request uuid, p_sale jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare access jsonb; a bm_private.pos_accounts%rowtype; s bm_private.pos_state%rowtype; b jsonb; d text; old_day jsonb; new_day jsonb; inv jsonb; logs jsonb; deductions jsonb; k text; v jsonb; n int; prior bigint; snap jsonb;
begin
 access:=bm_private.pos_access(p_token,'read',null,null,null);
 if access->>'status' is distinct from 'ok' then return access;end if;
 select ac.* into strict a from bm_private.pos_sessions ss join bm_private.pos_accounts ac on ac.id=ss.account_id where ss.token_hash=extensions.digest(p_token,'sha256');
 select * into strict s from bm_private.pos_state where workspace_id=a.workspace_id for update;
 if p_request is null or p_expected is null or p_expected<1 or p_expected>s.revision then return jsonb_build_object('status','invalid');end if;
 select revision into prior from bm_private.pos_revisions where workspace_id=a.workspace_id and request_id=p_request and account_id=a.id;
 if found then return jsonb_build_object('status','saved','revision',prior);end if;
 if (jsonb_typeof(p_sale)='object' and jsonb_typeof(p_sale->'items')='array' and jsonb_array_length(p_sale->'items') between 1 and 500 and octet_length(p_sale::text)<120000 and p_sale->>'id' ~ '^[a-zA-Z0-9_-]{1,120}$' and jsonb_typeof(p_sale->'total')='number' and (p_sale->>'total')::numeric>=0 and not(p_sale ? 'correctsSaleId') and not(p_sale ? 'pendingOrderIds')) is not true then return jsonb_build_object('status','invalid');end if;
 d:=p_sale->>'date';
 if d is distinct from (now() at time zone 'America/Mexico_City')::date::text then return jsonb_build_object('status','cash_closed');end if;
 if p_expected=s.revision then b:=s.data;else select data into b from bm_private.pos_revisions where workspace_id=a.workspace_id and revision=p_expected;end if;
 if b is null then return jsonb_build_object('status','conflict');end if;
 old_day:=b->'cashDays'->d;new_day:=s.data->'cashDays'->d;
 if old_day->>'openedAt' is null or old_day->>'openedAt' is distinct from new_day->>'openedAt' or new_day->>'opened' is distinct from 'true' or new_day->>'closed'='true' or old_day->>'closed'='true' then return jsonb_build_object('status','cash_closed');end if;
 if exists(select 1 from jsonb_array_elements(p_sale->'items') x where x->>'category'='drink' and ((b->'inventory') ? (x->>'productId')) is distinct from ((s.data->'inventory') ? (x->>'productId'))) then return jsonb_build_object('status','stock_conflict');end if;
 select coalesce(jsonb_object_agg(product,qty),'{}'::jsonb) into deductions from (select x->>'productId' product,count(*) qty from jsonb_array_elements(p_sale->'items') x where x->>'category'='drink' and (b->'inventory') ? (x->>'productId') group by 1) q;
 if deductions is distinct from p_sale->'stockDeductions' then return jsonb_build_object('status','stock_conflict');end if;
 inv:=b->'inventory';logs:=coalesce(b->'stockLog','[]'::jsonb);
 for k,v in select key,value from jsonb_each(deductions) loop
 n:=(v::text)::int;
 if (inv->k->>'fridge')::int<n then return jsonb_build_object('status','stock_conflict');end if;
 inv:=jsonb_set(inv,array[k,'fridge'],to_jsonb((inv->k->>'fridge')::int-n));
 logs:=logs||jsonb_build_array(jsonb_build_object('id',k,'label','Venta','warehouse',0,'fridge',-n,'date',d,'timestamp',p_sale->>'timestamp'));
 end loop;
 snap:=b||jsonb_build_object('sales',(b->'sales')||jsonb_build_array(p_sale),'inventory',inv,'stockLog',logs);
 return bm_private.pos_multi_guard_core(p_token,'save',p_expected,p_request,snap);
end $function$;
create or replace function bm_private.pos_multi_guard(p_token text,p_action text,p_expected bigint,p_request uuid,p_data jsonb) returns jsonb language plpgsql security definer set search_path='' as $$
declare r jsonb;
begin
 r:=bm_private.pos_access(p_token,'read',null,null,null);
 if r->>'status' is distinct from 'ok' or not exists(select 1 from bm_private.pos_accounts a join bm_private.pos_sessions z on z.account_id=a.id where z.token_hash=extensions.digest(p_token,'sha256') and a.permissions @> array['sales','cash','history','prices','inventory','stats']::text[]) then return jsonb_build_object('status','denied');end if;
 return bm_private.pos_multi_guard_core(p_token,p_action,p_expected,p_request,p_data);
end $$;
create or replace function bm_private.pos_queued_sale(p_token text,p_expected bigint,p_request uuid,p_sale jsonb) returns jsonb language plpgsql security definer set search_path='' as $$
declare r jsonb;
begin
 r:=bm_private.pos_access(p_token,'read',null,null,null);
 if r->>'status' is distinct from 'ok' or not exists(select 1 from bm_private.pos_accounts a join bm_private.pos_sessions z on z.account_id=a.id where z.token_hash=extensions.digest(p_token,'sha256') and a.permissions @> array['sales','cash','history','prices','inventory','stats']::text[]) then return jsonb_build_object('status','denied');end if;
 return bm_private.pos_queued_sale_core(p_token,p_expected,p_request,p_sale);
end $$;
create or replace function bm_private.pos_project(p_data jsonb,p_permissions text[],p_alias text) returns jsonb language plpgsql stable set search_path='' as $$
declare d text:=(now() at time zone 'America/Mexico_City')::date::text; s jsonb; c jsonb; inv jsonb; sales jsonb; cancelled jsonb; day jsonb; full_sales boolean:=p_permissions && array['history','stats','cash']::text[]; advanced boolean:=p_permissions @> array['sales','history','inventory']::text[];
begin
 if p_data is null or p_permissions @> array['sales','cash','history','prices','inventory','stats']::text[] then return p_data;end if;
 select coalesce(jsonb_agg(case when 'history'=any(p_permissions) or (x.value->>'date'=d and ('cash'=any(p_permissions) or ('sales'=any(p_permissions) and x.value->>'cashier'=p_alias))) then x.value else jsonb_build_object('id','stats-'||x.ordinality,'date',x.value->'date','total',x.value->'total','businessTotal',x.value->'businessTotal','thirdPartyTotal',x.value->'thirdPartyTotal','items',(select coalesce(jsonb_agg(jsonb_build_object('name',i->'name','thirdParty',coalesce(i->'thirdParty','false'::jsonb))),'[]'::jsonb) from jsonb_array_elements(coalesce(x.value->'items','[]'::jsonb)) i)) end order by x.ordinality),'[]'::jsonb) into sales from jsonb_array_elements(coalesce(p_data->'sales','[]'::jsonb)) with ordinality x where ('history'=any(p_permissions) or 'stats'=any(p_permissions)) or (x.value->>'date'=d and ('cash'=any(p_permissions) or ('sales'=any(p_permissions) and x.value->>'cashier'=p_alias)));
 select coalesce(jsonb_agg(x.value order by x.ordinality),'[]'::jsonb) into cancelled from jsonb_array_elements(coalesce(p_data->'cancelledSales','[]'::jsonb)) with ordinality x where 'history'=any(p_permissions);
 if 'cash'=any(p_permissions) then c:=p_data->'cashDays';
 else
 select coalesce(jsonb_object_agg(k,jsonb_build_object('opened',coalesce((v->>'opened')::boolean,false),'closed',coalesce((v->>'closed')::boolean,false),'openedAt',v->'openedAt','archiveViews',coalesce((v->>'archiveViews')::boolean,true),'opening',0,'counted',null,'movements','[]'::jsonb)),'{}'::jsonb) into c from jsonb_each(coalesce(p_data->'cashDays','{}'::jsonb)) e(k,v) where k=d or 'history'=any(p_permissions);
 end if;
 if not(coalesce(c,'{}'::jsonb) ? d) then c:=coalesce(c,'{}'::jsonb)||jsonb_build_object(d,jsonb_build_object('opening',7500,'opened',false,'closed',false,'counted',null,'movements','[]'::jsonb));end if;
 if 'inventory'=any(p_permissions) then inv:=p_data->'inventory';
 elsif 'sales'=any(p_permissions) then select coalesce(jsonb_object_agg(k,jsonb_build_object('warehouse',0,'fridge',v->'fridge')),'{}'::jsonb) into inv from jsonb_each(coalesce(p_data->'inventory','{}'::jsonb)) e(k,v);
 else inv:='{}'::jsonb;end if;
 return jsonb_build_object('prices',p_data->'prices','drinkPrices',coalesce(p_data->'drinkPrices','{}'::jsonb),'localPrices',coalesce(p_data->'localPrices','{}'::jsonb),'sales',sales,'cancelledSales',cancelled,'cashDays',c,'inventory',inv,'stockLog',case when 'inventory'=any(p_permissions) then coalesce(p_data->'stockLog','[]'::jsonb) else '[]'::jsonb end,'pendingOrders',case when advanced or 'cash'=any(p_permissions) then coalesce(p_data->'pendingOrders','[]'::jsonb) else '[]'::jsonb end);
end $$;
create or replace function bm_private.pos_scoped(p_token text,p_action text,p_expected bigint,p_request uuid,p_data jsonb) returns jsonb language plpgsql security definer set search_path='' as $$
declare r jsonb; a bm_private.pos_accounts%rowtype; s bm_private.pos_state%rowtype; projected jsonb; incoming jsonb; k text; allowed text[]:='{}'; prior bigint; full_access boolean; advanced boolean;
begin
 r:=bm_private.pos_access(p_token,case when p_action='logout' then 'logout' else 'read' end,null,null,null);
 if r->>'status' is distinct from 'ok' or p_action='logout' then return r;end if;
 select ac.* into strict a from bm_private.pos_accounts ac join bm_private.pos_sessions ss on ss.account_id=ac.id where ss.token_hash=extensions.digest(p_token,'sha256');
 select * into strict s from bm_private.pos_state where workspace_id=a.workspace_id for update;
 full_access:=a.permissions @> array['sales','cash','history','prices','inventory','stats']::text[];
 advanced:=a.permissions @> array['sales','history','inventory']::text[];
 if p_action='read' then return jsonb_build_object('status','ok','alias',a.alias,'role',a.role,'permissions',to_jsonb(a.permissions),'revision',s.revision,'data',bm_private.pos_project(s.data,a.permissions,a.alias),'updated_at',s.updated_at);end if;
 if p_action='sale' then
  if not('sales'=any(a.permissions)) then return jsonb_build_object('status','denied');end if;
  return bm_private.pos_queued_sale_core(p_token,p_expected,p_request,p_data)-'data';
 end if;
 if p_action not in ('save','reset') or p_action is null then return jsonb_build_object('status','invalid');end if;
 if full_access then return bm_private.pos_multi_guard_core(p_token,p_action,p_expected,p_request,p_data)-'data';end if;
 if p_action='reset' or p_request is null or p_expected is null or s.data is null then return jsonb_build_object('status','denied');end if;
 select revision into prior from bm_private.pos_revisions where workspace_id=a.workspace_id and request_id=p_request and account_id=a.id;
 if found then return jsonb_build_object('status','saved','revision',prior);end if;
 if p_expected is distinct from s.revision then return jsonb_build_object('status','conflict');end if;
 if jsonb_typeof(p_data) is distinct from 'object' or octet_length(p_data::text)>4000000 then return jsonb_build_object('status','invalid');end if;
 projected:=bm_private.pos_project(s.data,a.permissions,a.alias);incoming:=s.data;
 if 'cash'=any(a.permissions) then allowed:=allowed||array['cashDays'];end if;
 if 'prices'=any(a.permissions) then allowed:=allowed||array['prices','drinkPrices','localPrices'];end if;
 if 'inventory'=any(a.permissions) then allowed:=allowed||array['inventory','stockLog'];end if;
 if advanced then allowed:=allowed||array['sales','cancelledSales','pendingOrders'];end if;
 if cardinality(allowed)=0 then return jsonb_build_object('status','denied');end if;
 for k in select jsonb_object_keys(projected) loop
  if k=any(allowed) then
   if jsonb_typeof(p_data->k) is distinct from jsonb_typeof(projected->k) then return jsonb_build_object('status','invalid');end if;
   incoming:=jsonb_set(incoming,array[k],p_data->k);
  elsif (p_data->k) is distinct from (projected->k) then return jsonb_build_object('status','denied');end if;
 end loop;
 if exists(select 1 from jsonb_object_keys(p_data) z where not(projected ? z)) then return jsonb_build_object('status','denied');end if;
 if advanced and ((incoming->'sales') is distinct from (s.data->'sales') or (incoming->'cancelledSales') is distinct from (s.data->'cancelledSales') or (incoming->'pendingOrders') is distinct from (s.data->'pendingOrders')) and (coalesce((s.data->'cashDays'->((now() at time zone 'America/Mexico_City')::date::text)->>'opened')::boolean,false) is not true or coalesce((s.data->'cashDays'->((now() at time zone 'America/Mexico_City')::date::text)->>'closed')::boolean,false)) then return jsonb_build_object('status','cash_closed');end if;
 -- Restricted staff may not rewrite an existing sale or an archived cancellation.
 if advanced and (
 exists(select 1 from jsonb_array_elements(s.data->'sales') old where exists(select 1 from jsonb_array_elements(incoming->'sales') n where n->>'id'=old->>'id' and n<>old))
 or exists(select 1 from jsonb_array_elements(coalesce(s.data->'cancelledSales','[]'::jsonb)) old where not exists(select 1 from jsonb_array_elements(incoming->'cancelledSales') n where n=old))
 or exists(select 1 from jsonb_array_elements(s.data->'sales') old where not exists(select 1 from jsonb_array_elements(incoming->'sales') n where n->>'id'=old->>'id') and (old->>'date' is distinct from (now() at time zone 'America/Mexico_City')::date::text or not exists(select 1 from jsonb_array_elements(incoming->'cancelledSales') n where n->>'id'=old->>'id' and n-'cancelledAt'-'cancelReason'-'replacedBy'=old)))
 or exists(select 1 from jsonb_array_elements(incoming->'sales') n where not exists(select 1 from jsonb_array_elements(s.data->'sales') old where old->>'id'=n->>'id') and (n->>'date' is distinct from (now() at time zone 'America/Mexico_City')::date::text or not(n ? 'pendingOrderIds' or n ? 'correctsSaleId') or coalesce((s.data->'cashDays'->(n->>'date')->>'opened')::boolean,false) is not true or coalesce((s.data->'cashDays'->(n->>'date')->>'closed')::boolean,false)))
 or exists(select 1 from jsonb_array_elements(incoming->'cancelledSales') n where not exists(select 1 from jsonb_array_elements(coalesce(s.data->'cancelledSales','[]'::jsonb)) old where old=n) and not exists(select 1 from jsonb_array_elements(s.data->'sales') old where old=n-'cancelledAt'-'cancelReason'-'replacedBy' and not exists(select 1 from jsonb_array_elements(incoming->'sales') remain where remain->>'id'=old->>'id')))
 or (select count(*) from jsonb_array_elements(incoming->'sales'))<>(select count(distinct n->>'id') from jsonb_array_elements(incoming->'sales') n)
 ) then return jsonb_build_object('status','denied');end if;
 if incoming=s.data then return jsonb_build_object('status','saved','revision',s.revision);end if;
 return bm_private.pos_multi_guard_core(p_token,'save',p_expected,p_request,incoming)-'data';
end $$;
create or replace function public.bm_pos_scoped_login(p_workspace uuid,p_alias text,p_pin text) returns jsonb language sql set search_path='' as $$select bm_private.pos_scoped_login(p_workspace,p_alias,p_pin)$$;
create or replace function public.bm_pos_scoped(p_token text,p_action text,p_expected bigint,p_request uuid,p_data jsonb) returns jsonb language sql set search_path='' as $$select bm_private.pos_scoped(p_token,p_action,p_expected,p_request,p_data)$$;
revoke all on function bm_private.pos_multi_guard_core(text,text,bigint,uuid,jsonb),bm_private.pos_queued_sale_core(text,bigint,uuid,jsonb),bm_private.pos_project(jsonb,text[],text) from public,anon,authenticated;
revoke all on function bm_private.pos_scoped_login(uuid,text,text),bm_private.pos_scoped(text,text,bigint,uuid,jsonb),public.bm_pos_scoped_login(uuid,text,text),public.bm_pos_scoped(text,text,bigint,uuid,jsonb) from public,anon,authenticated;
grant execute on function bm_private.pos_scoped_login(uuid,text,text),bm_private.pos_scoped(text,text,bigint,uuid,jsonb),public.bm_pos_scoped_login(uuid,text,text),public.bm_pos_scoped(text,text,bigint,uuid,jsonb) to anon,authenticated;

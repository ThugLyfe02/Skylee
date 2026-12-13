import type {Feature} from './FrontierWorkbench';

export const HORIZON_FAMILIES:Feature[]=[
 {key:"axiom_constitution",name:"AXIOM constitutional lifecycle",tag:"POLICY & REPRODUCIBILITY",description:"Run bounded policy gates, memory revisions, performance and failure evaluation, discovery and signed audit.",boundary:"Declared evidence; no automatic production authority or global memory mutation.",steps:["Bind exact sources","Declare typed inputs","Inspect checked results"],operations:['axiom.omega', 'axiom.mnemosyne', 'axiom.helios', 'axiom.morpheus', 'axiom.cassandra', 'axiom.genesis', 'axiom.antibody', 'axiom.argus']},
 {key:"axiom_institution",name:"AXIOM institutional lifecycle",tag:"EXECUTION & QUALIFICATION",description:"Compose evidence checks, compare specialist trials, evaluate scientific candidates and recovery objectives.",boundary:"Bounded reviewed inputs; no automatic deployment, verified semantic truth or live recovery guarantee.",steps:["Bind exact sources","Declare finite models","Inspect evidence and limits"],operations:['axiom.singularity', 'axiom.veritas', 'axiom.ouroboros', 'axiom.hyperion', 'axiom.archimedes', 'axiom.pantheon', 'axiom.obsidian', 'axiom.eternity', 'axiom.live_veritas']},
 {key:"axiom_genome",name:"AXIOM institutional intelligence",tag:"KNOWLEDGE & QUALIFICATION",description:"Compile source assertions, test temporal consistency, evaluate reasoning plans and verify continuity manifests.",boundary:"Reviewed finite inputs; no automatic promotion or independent real-world truth guarantee.",steps:["Bind reviewed sources","Supply the typed model","Inspect reproducible findings"],operations:['axiom.aletheia', 'axiom.nemesis', 'axiom.chronos', 'axiom.daedalus', 'axiom.metis', 'axiom.palimpsest', 'axiom.oracle', 'axiom.prometheus', 'axiom.atlas', 'axiom.aegis']},
 {key:"axiom_frontier",name:"AXIOM intelligence qualification",tag:"RELIABILITY & REPLAY",description:"Screen reliability, freshness, compute allocation, provenance and paired experiments.",boundary:"Advisory measurements of declared inputs; no automatic routing or release authority.",steps:["Bind exact reviewed evidence","Declare the evaluation model","Inspect replay and limitations"],operations:['axiom.circuit', 'axiom.depreciate', 'axiom.capital', 'axiom.ground_truth', 'axiom.counterfactual', 'axiom.mutation', 'axiom.contamination', 'axiom.science']},
 {key:'axiom_hardening',name:'AXIOM epistemic hardening',tag:'CLAIMS, BENCHMARKS & BUDGETS',description:'Check explicit numeric claims, score reviewed benchmarks, qualify candidate verifiers, and run bounded local adversarial review.',boundary:'Declared labels are not independent ground truth; live evaluations require real local models. No automatic routing promotion.',steps:['Bind reviewed evidence','Select a measurement or local workflow','Inspect results and limitations'],operations:['axiom.claims', 'axiom.benchmark', 'axiom.qualify', 'axiom.regression', 'axiom.budget', 'axiom.invalidate', 'axiom.specialist', 'axiom.attribution', 'axiom.adaptive_review', 'axiom.live_benchmark','axiom.paired_benchmark']},
 {key:'axiom_audio',name:'AXIOM audio evidence',tag:'CONSENTED PCM QUALITY',description:'Measure timestamped clipping, signal levels and spectral summaries for a selected audio file.',boundary:'No lie detection, identity, stress or mental-state inference.',steps:['Bind participant authorization','Select the owned PCM file and digest','Inspect frame-level quality diagnostics'],operations:['axiom.audio']},
 {key:'axiom_protocol',name:'AXIOM signed state replay',tag:'ED25519 & EVENT CHAINS',description:'Verify signed events against a reviewed state policy, sequence and signer bindings.',boundary:'Offline replay; no real-world oracle truth or asset release.',steps:['Bind the agreement','Declare permitted transitions and signer keys','Verify event chain'],operations:['axiom.protocol']},
 {key:'axiom_defense',name:'AXIOM defensive crucible',tag:'FINITE MODEL REGRESSION',description:'Compare reviewed baseline and candidate invariants and protected functional traces.',boundary:'Finite models only; no uploaded binary execution or exploit synthesis.',steps:['Bind system evidence','Declare baseline and candidate','Inspect counterexamples and regression gate'],operations:['axiom.defense']},
 {key:'axiom_factory',name:'AXIOM build qualification',tag:'DEPENDENCY WAVES & RECEIPTS',description:'Plan digest-bound component build waves and compare declared build observations.',boundary:'Planning and receipt comparison, not an executed build or authorized deployment.',steps:['Bind the specification','Declare dependencies and acceptance checks','Inspect reproducibility evidence'],operations:['axiom.factory']},
 {key:'axiom_premises',name:'AXIOM premise ledger',tag:'EXACT RATIONAL BOUNDS',description:'Compare required and observed intervals and keep missing evidence distinct from contradictions.',boundary:'Checks declared numerical interpretations, not semantic or factual truth.',steps:['Bind evidence','Declare required and observed ranges','Inspect disjoint, contained or unknown premises'],operations:['axiom.premises']},
 {key:'axiom_negotiate',name:'AXIOM negotiation lab',tag:'PARTICIPATION & PARETO',description:'Compare declared mutual utility scenarios and robust participation constraints.',boundary:'No inferred personal motives or guaranteed acceptance.',steps:['Bind assumptions','Declare scenarios and reservation utilities','Inspect robust feasible options'],operations:['axiom.negotiate']},
 {key:'axiom_meta',name:'AXIOM adaptation lab',tag:'HELD-OUT META-LEARNING',description:'Compare a finite Reptile initialization with a zero-initialized adaptation baseline on separate tasks.',boundary:'Private linear-regression experiment, not a federated LoRA model.',steps:['Bind evidence and consent','Declare separate tasks','Inspect held-out errors'],operations:['axiom.meta']},
 {key:'axiom_world',name:'AXIOM world model',tag:'BAYESIAN FREE ENERGY',description:'Update declared hypotheses using conditional likelihoods and inspect information gain and evidence.',boundary:'Finite specified model, not a learned world model.',steps:['Bind source evidence','Declare priors and likelihoods','Inspect posterior and evidence'],operations:['axiom.world']},
 {key:'axiom_glue',name:'AXIOM consistency',tag:'SHEAF RESTRICTION RESIDUALS',description:'Reconcile numerical local sections under declared linear restrictions and identify incompatible overlaps.',boundary:'Graph sheaf only; topology and discrepancy do not establish deceit.',steps:['Bind the local observations','Declare restriction maps','Inspect residual and projection'],operations:['axiom.glue']},
 {key:'axiom_fork',name:'AXIOM reality forks',tag:'PAIRED PATHS & HOLDOUT',description:'Compare stochastic policies under common shocks and evaluate the selected policy on held-out paths.',boundary:'Conditional simulation, not measured real-world odds.',steps:['Bind assumptions','Declare policies and stochastic model','Inspect holdout outcomes'],operations:['axiom.fork']},
 {key:'axiom_match',name:'AXIOM opportunity matching',tag:'CONSTRAINED ASSIGNMENT',description:'Match declared capabilities to eligible requirements with maximum total score.',boundary:'No live sourcing or claim of real-world eligibility.',steps:['Bind source evidence','Declare scores and eligible edges','Inspect assignment and missing requirements'],operations:['axiom.match']},
 {key:'dialect',name:'Private dialect',tag:'REVERSIBLE CODING & TOKEN COST',description:'Fit a frozen private dictionary, encode new passages and inspect measured byte and tokenizer costs.',boundary:'The codec is reversible within its declared format. It is not encryption, a learned secret language or guaranteed context savings.',steps:['Select exact training passages','Encode with the frozen dictionary','Decode and compare actual costs'],operations:['dialect.fit','dialect.encode','dialect.decode','dialect.ast_pack']},
 {key:'royalty',name:'Knowledge credits',tag:'FINITE SHAPLEY & FUNDED LEDGER',description:'Attribute a reviewed finite coalition game and allocate noncash credits from an enrolled budget.',boundary:'Attribution is exact for the supplied value function. It does not establish causal ownership of an answer or unlimited compute.',steps:['Bind consented contributions and measured coalitions','Inspect attribution and assumptions','Approve a bounded settlement'],operations:['royalty.value','royalty.settle','royalty.balance']},
 {key:'governor',name:'Dialogue governor',tag:'EXPLICIT PRESENTATION CONTROL',description:'Plan bounded detail and challenge adjustments under a declared linear model, then choose the settings yourself.',boundary:'The controller models presentation levels. It does not diagnose stress, cognition or personality.',steps:['Declare observed and desired presentation','Inspect the finite control path','Review your preferred settings'],operations:['governor.plan','governor.review']},
 {key:'probe',name:'Authorized canary exercises',tag:'INSPECTABLE TEST DOCUMENTS',description:'Create source-bound exercise documents and inspect returned markers in an authorized test.',boundary:'No covert tracking, external dispatch or deceptive financial changes. Marker matches identify a variant, not a guilty person.',steps:['Approve the owned exercise scope','Create an inspectable canary document','Inspect the supplied response'],operations:['probe.prepare','probe.inspect']},
 {key:'survival',name:'Obsolescence horizon',tag:'CENSORED LIFETIMES & UNCERTAINTY',description:'Fit Kaplan–Meier and Weibull lifetimes to a reviewed dated concept cohort.',boundary:'Forecasts depend on the event definition, censoring and population assumptions. They are not exact future regulatory or technical facts.',steps:['Bind dated cohort observations','Inspect survival fit and uncertainty','Compare explicit future horizons'],operations:['survival.fit','survival.forecast']},
 {key:'voice',name:'Consented voice copilot',tag:'VISIBLE LOCAL AUDIO & SOURCES',description:'Capture a short microphone chunk with explicit notice, append local transcripts and surface exact vault reminders.',boundary:'Speech recognition is fallible. The durable workflow provides no stealth recording or guaranteed call latency.',steps:['Confirm participant authorization and visible capture','Append ordered partial or final segments','Inspect source reminders and finalize'],operations:['voice.open','voice.append','voice.finalize','voice.assist']},
 {key:'prior_art',name:'Invention evidence',tag:'CLAIM ELEMENTS & PRIMARY SOURCES',description:'Map reviewed invention elements against supplied primary-source passages and prepare an evidence-grounded draft.',boundary:'The matrix covers selected sources. It is not a patentability opinion, complete prior-art search or filing.',steps:['Define dated claim elements','Inspect the source comparison matrix','Review a bounded draft'],operations:['prior_art.define','prior_art.matrix','prior_art.draft']},
 {key:'chaos',name:'Deterministic chaos lab',tag:'SEEDED EVENTS & FAILURE REPLAY',description:'Run a declared service-state model through a reproducible fault schedule and inspect concrete invariant failures.',boundary:'The finite simulator does not recreate an uploaded production stack or prove resilience outside its modeled faults.',steps:['Approve the system and failure model','Run the seeded event schedule','Inspect invariant traces and recovery behavior'],operations:['chaos.define','chaos.run']},
 {key:'hardware',name:'Hardware dependency lens',tag:'BOUNDED BOM, NETLIST & MESH',description:'Parse supported physical artifact formats and inspect declared component and supply dependencies.',boundary:'Coverage is limited to the supported formats and source data. No unmeasured tolerance, counterfeit or geopolitical claim is inferred.',steps:['Upload and bind a supported artifact','Inspect normalized physical structure','Review dependency and supply findings'],operations:['hardware.parse','hardware.analyze']},
 {key:'portable',name:'Portable private context',tag:'RECIPIENT ENCRYPTION & SIGNED DELTAS',description:'Export selected owner context to a device-held key and review signed offline changes without overwriting current evidence.',boundary:'This is an encrypted context package, not an air-gapped operating system, TPM attestation or portable model checkpoint.',steps:['Generate device keys locally','Seal approved context for that recipient','Review conflicts on signed return'],operations:['portable.seal','portable.merge']},
 {key:'spectral',name:'Structural influence map',tag:'SPECTRA, RESISTANCE & HODGE',description:'Analyze weighted graph structure and separate declared pairwise flow into gradient and cyclic components.',boundary:'Structural leverage is a property of the supplied graph. It does not identify hidden motives or real-world shadow control.',steps:['Bind pairwise observations','Compute graph spectra and projections','Inspect structural bottlenecks and residuals'],operations:['spectral.analyze']},
 {key:'conjecture',name:'Conjecture laboratory',tag:'BOUNDED PROGRAMS & HOLDOUT',description:'Search restricted arithmetic candidates and challenge them against separate source-bound observations.',boundary:'Passing finite examples does not establish a theorem, scientific discovery or universal generalization.',steps:['Separate training and held-out observations','Search the bounded expression grammar','Inspect falsification and limitations'],operations:['conjecture.search','conjecture.check']},
 {key:'shield',name:'Extraction defense',tag:'ADVISORY OOD & HONEST RATE LIMITS',description:'Fit a bounded observation model, inspect anomalous queries and review explicit admission limits.',boundary:'Anomaly scores are not proof of malicious intent. The gateway never serves poisoned answers as a hidden countermeasure.',steps:['Fit reviewed baseline observations','Assess new source-bound observations','Review bounded admission policy'],operations:['shield.fit','shield.assess','shield.policy']},
 {key:'spatial',name:'Source constellation',tag:'OFFLINE GRAPH & OPTIONAL SOUND',description:'Explore a source-bound graph in a fixed offline Canvas viewer with exact quotes, filters and opt-in sonification.',boundary:'Layout distance is not semantic certainty or causation. No eye tracking, hidden interaction capture or frame-rate guarantee.',steps:['Approve the declared graph','Inspect sources in the isolated viewer','Export HTML, SVG or JSON'],operations:['spatial.compile','spatial.export']},
 {key:'structuring',name:'Jurisdiction model planner',tag:'DATED RULES & PARETO CHOICES',description:'Evaluate finite approved entity and flow configurations against dated constraints and explicit objectives.',boundary:'The optimizer checks the reviewed encoding. Legal completeness, interpretation and current applicability require expert review.',steps:['Bind dated rules and configuration choices','Run bounded feasibility and Pareto search','Inspect allocations and source assumptions'],operations:['structuring.define','structuring.optimize']},
 {key:'consolidation',name:'Reviewed consolidation',tag:'EXACT SPANS & BUDGETED MEMORY',description:'Select useful private source spans within a byte budget, review the proposal and retrieve approved memory.',boundary:'Selection neither invents cross-user insights nor deletes originals. The utility model is owner-declared.',steps:['Declare source utility and decay assumptions','Review the selected verbatim spans','Recall exact memory with citations'],operations:['consolidation.propose','consolidation.review','consolidation.recall']},
 {key:'automata',name:'Behavioral model laboratory',tag:'PASSIVE TRACES & COUNTEREXAMPLES',description:'Infer finite-state hypotheses from explicitly authorized traces and compare their accepted languages.',boundary:'No network probing occurs. A consistent model does not reveal a competitor’s hidden implementation or economics.',steps:['Bind accepted and rejected traces','Learn a bounded state hypothesis','Compare languages or predict supplied traces'],operations:['automata.learn','automata.check','automata.predict']},
 {key:'credential',name:'Verification credentials',tag:'SIGNED RECEIPTS & SELECTIVE DISCLOSURE',description:'Issue a software-signed receipt over replayed computations and disclose selected checked assertions.',boundary:'Merkle membership and gateway signatures are not a zkVM proof, hardware attestation or guarantee of source truth.',steps:['Select replayable computations and predicates','Issue the approved audience-bound receipt','Disclose and independently verify'],operations:['credential.issue','credential.disclose','credential.verify']},
 {key:'adaptive',name:'Your presentation profile',tag:'EXPLICIT CHOICES & OWNER OVERRIDES',description:'Estimate preference uncertainty from voluntary choices, then choose how detail, challenge, visuals and pace are presented.',boundary:'This is a private presentation preference model. It does not infer a diagnosis, neurological signature or hidden personality.',steps:['Confirm your source-bound choices','Inspect posterior uncertainty','Approve or override every setting'],operations:['adaptive.fit','adaptive.review']},
 {key:'compute',name:'Compute economics',tag:'MEASURED OFFERS & PINNED EXECUTION',description:'Compare reviewed local offers, interruption costs and checkpoint compatibility before bounded execution.',boundary:'The planner does not buy capacity, migrate active provider streams or claim local compute is free.',steps:['Bind dated offer measurements','Inspect cost, time and compatibility','Approve pinned local execution'],operations:['compute.plan','compute.execute','compute.compatibility']},
];

export const HORIZON_REPLAY_OPERATIONS:Record<string,string>={
 "axiom.singularity":"axiom_singularity",
 "axiom.veritas":"axiom_veritas",
 "axiom.ouroboros":"axiom_ouroboros",
 "axiom.hyperion":"axiom_hyperion",
 "axiom.archimedes":"axiom_archimedes",
 "axiom.pantheon":"axiom_pantheon",
 "axiom.obsidian":"axiom_obsidian",
 "axiom.eternity":"axiom_eternity",
 "axiom.omega":"axiom_omega",
 "axiom.mnemosyne":"axiom_mnemosyne",
 "axiom.helios":"axiom_helios",
 "axiom.morpheus":"axiom_morpheus",
 "axiom.cassandra":"axiom_cassandra",
 "axiom.genesis":"axiom_genesis",
 "axiom.antibody":"axiom_antibody",
 "axiom.argus":"axiom_argus",

 "axiom.aletheia":"axiom_aletheia",
 "axiom.nemesis":"axiom_nemesis",
 "axiom.chronos":"axiom_chronos",
 "axiom.daedalus":"axiom_daedalus",
 "axiom.metis":"axiom_metis",
 "axiom.palimpsest":"axiom_palimpsest",
 "axiom.oracle":"axiom_oracle",
 "axiom.prometheus":"axiom_prometheus",
 "axiom.atlas":"axiom_atlas",
 "axiom.aegis":"axiom_aegis",

 "axiom.circuit":"axiom_circuit",
 "axiom.depreciate":"axiom_depreciate",
 "axiom.capital":"axiom_capital",
 "axiom.ground_truth":"axiom_ground_truth",
 "axiom.counterfactual":"axiom_counterfactual",
 "axiom.mutation":"axiom_mutation",
 "axiom.contamination":"axiom_contamination",
 "axiom.science":"axiom_science",

 "axiom.claims":"axiom_claims",
 "axiom.benchmark":"axiom_benchmark",
 "axiom.qualify":"axiom_qualify",
 "axiom.regression":"axiom_regression",
 "axiom.budget":"axiom_budget",
 "axiom.invalidate":"axiom_invalidate",
 "axiom.specialist":"axiom_specialist",
 "axiom.attribution":"axiom_attribution",

 "axiom.audio":"axiom_audio",
 "axiom.protocol":"axiom_protocol","axiom.defense":"axiom_defense","axiom.factory":"axiom_factory",
 "axiom.premises":"axiom_premises","axiom.negotiate":"axiom_negotiate","axiom.meta":"axiom_meta",
 "axiom.world":"axiom_world","axiom.glue":"axiom_glue","axiom.fork":"axiom_fork","axiom.match":"axiom_match",
 'dialect.fit':'dialect','dialect.encode':'dialect','dialect.ast_pack':'dialect',
 'royalty.value':'royalty','governor.review':'governor','survival.fit':'survival','survival.forecast':'survival',
 'voice.finalize':'voice','voice.assist':'voice','prior_art.matrix':'prior_art','prior_art.draft':'prior_art',
 'chaos.run':'chaos','hardware.analyze':'hardware','spectral.analyze':'spectral',
 'conjecture.search':'conjecture','conjecture.check':'conjecture','shield.assess':'shield',
 'spatial.compile':'spatial','structuring.optimize':'structuring','consolidation.review':'consolidation',
 'consolidation.recall':'consolidation','automata.learn':'automata','automata.check':'automata',
 'adaptive.review':'adaptive','compute.plan':'compute','compute.compatibility':'compute',
};

export const HORIZON_COMPUTATION_SCOPES:Record<string,string|null>={
 axiom_singularity:"memory",
 axiom_veritas:"memory",
 axiom_ouroboros:"memory",
 axiom_hyperion:"memory",
 axiom_archimedes:"memory",
 axiom_pantheon:"memory",
 axiom_obsidian:"memory",
 axiom_eternity:"memory",
 axiom_omega:"memory",
 axiom_mnemosyne:"memory",
 axiom_helios:"memory",
 axiom_morpheus:"memory",
 axiom_cassandra:"memory",
 axiom_genesis:"memory",
 axiom_antibody:"memory",
 axiom_argus:"memory",

 axiom_aletheia:"memory",
 axiom_nemesis:"memory",
 axiom_chronos:"memory",
 axiom_daedalus:"memory",
 axiom_metis:"memory",
 axiom_palimpsest:"memory",
 axiom_oracle:"memory",
 axiom_prometheus:"memory",
 axiom_atlas:"memory",
 axiom_aegis:"memory",

 axiom_circuit:"memory",
 axiom_depreciate:"memory",
 axiom_capital:"memory",
 axiom_ground_truth:"memory",
 axiom_counterfactual:"memory",
 axiom_mutation:"memory",
 axiom_contamination:"memory",
 axiom_science:"memory",

 axiom_claims:"memory",
 axiom_benchmark:"memory",
 axiom_qualify:"memory",
 axiom_regression:"memory",
 axiom_budget:"memory",
 axiom_invalidate:"memory",
 axiom_specialist:"memory",
 axiom_attribution:"memory",

 axiom_audio:"memory",
 axiom_protocol:"simulation",axiom_defense:"simulation",axiom_factory:"artifact_execution",
 axiom_premises:"memory",axiom_negotiate:"simulation",axiom_meta:"training",
 axiom_world:"simulation",axiom_glue:"memory",axiom_fork:"simulation",axiom_match:"memory",
 dialect:'memory',royalty:'shared_patterns',governor:'memory',survival:'memory',voice:'memory',
 prior_art:'memory',chaos:'simulation',hardware:'memory',spectral:'memory',conjecture:'simulation',
 shield:'memory',spatial:'artifact_execution',structuring:'simulation',consolidation:'memory',
 automata:'simulation',adaptive:'memory',compute:'precompute',
};

type Json=Record<string,unknown>;
export type ExactQuote={source_id:string;payload_sha256:string;pointer:string;start:number;text:string};

/** Extend a server-generated form. IDs, source facts and approvals are never invented. */
export function horizonStarter(operation:string,base:Json,quote?:ExactQuote):Json{
 const form:Json=structuredClone(base), source=quote?structuredClone(quote):undefined;
 const nextHour=()=>new Date(Date.now()+60*60*1000).toISOString();
 const bind=(field:string)=>{if(source)form[field]=source;};
 const bindMany=(field:string)=>{if(source)form[field]=[source];};
 if(operation.startsWith('axiom.')){bindMany('evidence');form.owner_approved=false;}
 if(operation==='axiom.audio')form.participants_authorized=false;
 if(operation==='dialect.fit'){bindMany('passages');form.owner_approved=false;}
 if(operation==='dialect.encode'){bindMany('passages');form.measure_local_tokenizer=false;}
 if(operation==='dialect.ast_pack'){bindMany('expressions');form.variables=[];form.owner_approved=false;}
 if(operation==='governor.plan'){
  form.observed={detail:.5,challenge:.5};form.target={detail:.5,challenge:.5};form.horizon=5;
  form.owner_declared_observations=false;bind('observation');
 }
 if(operation==='governor.review'){
  form.selected={detail:.5,challenge:.5};form.owner_approved=false;form.expires_at=nextHour();
 }
 if(operation==='survival.fit'){form.as_of=new Date().toISOString();form.owner_approved=false;form.independent_censoring_approved=false;}
 if(operation==='survival.forecast'){form.current_age_days=0;form.horizons_days=[30,90,365];}
 if(operation==='voice.open'){
  form.recording_visible=false;form.participants_authorized=false;form.local_processing_only=true;form.expires_at=nextHour();bind('participant_notice');
 }
 if(operation==='voice.append'){
  form.sequence=1;form.utterance_index=1;form.start_ms=0;form.end_ms=1000;form.is_final=false;
  if(source)form.segment={mode:'transcript',evidence:source,owner_confirmed_transcription:false};
 }
 if(operation==='voice.finalize'){form.expected_events=1;form.owner_confirmed_stop=false;}
 if(operation==='voice.assist'){form.limit=5;bindMany('source_quotes');}
 if(operation==='spatial.compile'){
  form.iterations=80;form.seed=11;form.edges=[];form.owner_approved=false;
  if(source)form.nodes=[{key:'source',label:'Selected source',group:'reviewed',declared_risk:0,evidence:source}];
 }
 if(operation==='spatial.export')form.formats=['html','svg','json'];
 if(operation==='consolidation.propose'){
  form.reference_time=new Date().toISOString();form.half_life_days=90;form.byte_budget=8192;form.owner_confirmed_signals=false;
  if(source)form.items=[{key:'source',evidence:source,observed_at:form.reference_time,importance:.5,helpful_count:0,unhelpful_count:0,foundational:false}];
 }
 if(operation==='consolidation.review'){form.owner_approved=false;form.expires_at=nextHour();}
 if(operation==='consolidation.recall')form.limit=5;
 if(operation==='adaptive.fit'){form.prior_alpha=1;form.prior_beta=1;form.credible_mass=.95;form.owner_confirmed_choices=false;}
 if(operation==='adaptive.review'){
  form.selected={detail:.5,challenge:.5,visuals:.5,pace:.5};form.owner_approved=false;form.expires_at=nextHour();
 }
 if(operation==='compute.plan'){bind('prompt');form.max_output_tokens=256;form.checkpointable_batch=false;form.owner_reviewed_measurements=false;}
 if(operation==='portable.seal'){bindMany('sources');form.owner_approved_export=false;}
 if(operation==='portable.merge')form.owner_reviewed_current_bindings=false;
 if(operation==='credential.issue'){form.expires_in_hours=24;form.owner_approved_disclosure=false;}
 if(operation==='credential.disclose')form.owner_approved_disclosure=false;
 if(operation==='royalty.value')form.owner_reviewed=false;
 if(operation==='royalty.settle')form.owner_approved=false;
 if(operation==='hardware.parse')form.format='bom_csv';
 if(operation==='hardware.analyze'){form.owner_approved=false;form.use_undated_csv_supply_assertions=false;}
 if(operation==='automata.learn'){form.max_merge_attempts=256;form.authorized_observations_approved=false;}
 if(operation==='automata.check')form.max_product_states=4096;
 return form;
}
